package teams

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/audit"
	"github.com/nhridoy/shetu-server/internal/models"
	"github.com/nhridoy/shetu-server/internal/policy"
)

func enableTwoFactor(t *testing.T, f teamFixture, user uuid.UUID) {
	t.Helper()
	now := time.Now()
	if err := f.db.Create(&models.TwoFactor{UserID: user, Secret: "s", EnabledAt: &now}).Error; err != nil {
		t.Fatal(err)
	}
}

func (f teamFixture) setPolicy(user uuid.UUID, body map[string]any) (int, map[string]any) {
	w := f.do(http.MethodPatch, "/api/v1/teams/"+f.team.String(), user, body)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestPolicyOwnerTurnsOnTwoFactor(t *testing.T) {
	f := newTeamFixture(t)
	if code, out := f.setPolicy(f.owner, map[string]any{"require_two_factor": true}); code != http.StatusConflict ||
		out["error"].(map[string]any)["code"] != "TWO_FACTOR_NEEDED" {
		t.Fatalf("without own two-factor: %d %v", code, out)
	}
	enableTwoFactor(t, f, f.owner)
	code, out := f.setPolicy(f.owner, map[string]any{"require_two_factor": true})
	if code != http.StatusOK || out["data"].(map[string]any)["require_two_factor"] != true {
		t.Fatalf("turn on: %d %v", code, out)
	}
	var team models.Team
	f.db.First(&team, "id = ?", f.team)
	if !team.RequireTwoFactor || team.Name != "Ops" {
		t.Fatalf("stored: %+v", team)
	}
	var events []models.TeamAuditEvent
	f.db.Where("team_id = ? AND action = ?", f.team, audit.PolicyChanged).Find(&events)
	if len(events) != 1 || events[0].Detail != "require_two_factor=on" {
		t.Fatalf("audit: %+v", events)
	}
	// Turning it off never needs two-factor, so nobody gets stuck with it.
	f.db.Where("user_id = ?", f.owner).Delete(&models.TwoFactor{})
	if code, out := f.setPolicy(f.owner, map[string]any{"require_two_factor": false}); code != http.StatusOK ||
		out["data"].(map[string]any)["require_two_factor"] != false {
		t.Fatalf("turn off: %d %v", code, out)
	}
}

func TestPolicyMemberCannotChange(t *testing.T) {
	f := newTeamFixture(t)
	enableTwoFactor(t, f, f.member)
	if code, _ := f.setPolicy(f.member, map[string]any{"require_two_factor": true}); code != http.StatusForbidden {
		t.Fatalf("member: %d", code)
	}
}

func TestPolicyRenameStillWorks(t *testing.T) {
	f := newTeamFixture(t)
	code, out := f.setPolicy(f.owner, map[string]any{"name": "Platform"})
	if code != http.StatusOK || out["data"].(map[string]any)["name"] != "Platform" {
		t.Fatalf("rename: %d %v", code, out)
	}
	var team models.Team
	f.db.First(&team, "id = ?", f.team)
	if team.RequireTwoFactor {
		t.Fatal("rename changed the policy")
	}
}

func TestPolicyEmptyPatchRefused(t *testing.T) {
	f := newTeamFixture(t)
	if code, _ := f.setPolicy(f.owner, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("empty: %d", code)
	}
	if code, _ := f.setPolicy(f.owner, map[string]any{"name": "  "}); code != http.StatusBadRequest {
		t.Fatalf("blank name: %d", code)
	}
}

// blockedFixture: f.team requires two-factor, has one vault with an envelope for the member,
// and the member has no two-factor.
func blockedFixture(t *testing.T) (teamFixture, uuid.UUID) {
	t.Helper()
	f := newTeamFixture(t)
	vault := uuid.New()
	f.db.Create(&models.Vault{ID: vault, OwnerID: f.owner, TeamID: &f.team, Kind: "team", Name: "Shared", KeyEpoch: 1, RotationState: "ready"})
	f.db.Create(&models.VaultKeyEnvelope{ID: uuid.New(), VaultID: vault, TeamID: f.team, Epoch: 1, RecipientUserID: f.member,
		RecipientFingerprint: "fp", EphemeralPublicKey: "k", Nonce: "n", Ciphertext: "c", CreatedAt: "2026-12-11T00:00:00.000Z"})
	f.db.Model(&models.Team{}).Where("id = ?", f.team).Update("require_two_factor", true)
	return f, vault
}

func snapshotJSON(t *testing.T, f teamFixture, user uuid.UUID) struct {
	Teams   []map[string]any `json:"teams"`
	Members []map[string]any `json:"members"`
	Vaults  []map[string]any `json:"vaults"`
} {
	t.Helper()
	has, err := policy.HasTwoFactor(f.db, user)
	if err != nil {
		t.Fatal(err)
	}
	snap, _, _, err := teamSyncSnapshot(f.db, user, has, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap)
	var out struct {
		Teams   []map[string]any `json:"teams"`
		Members []map[string]any `json:"members"`
		Vaults  []map[string]any `json:"vaults"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPolicySnapshotMarksBlocked(t *testing.T) {
	f, _ := blockedFixture(t)
	snap := snapshotJSON(t, f, f.member)
	if len(snap.Teams) != 1 || snap.Teams[0]["blocked"] != "two_factor_required" || snap.Teams[0]["require_two_factor"] != true {
		t.Fatalf("teams: %v", snap.Teams)
	}
	if len(snap.Vaults) != 0 {
		t.Fatalf("vaults sent to a blocked member: %v", snap.Vaults)
	}
	// Members stay, so the member list and key rotation keep working.
	if len(snap.Members) != 2 {
		t.Fatalf("members: %v", snap.Members)
	}
	enableTwoFactor(t, f, f.owner)
	owner := snapshotJSON(t, f, f.owner)
	if _, blocked := owner.Teams[0]["blocked"]; blocked || len(owner.Vaults) != 1 {
		t.Fatalf("owner with two-factor: %v %v", owner.Teams, owner.Vaults)
	}
}

func TestPolicyNoEnvelopesWhileBlocked(t *testing.T) {
	f, _ := blockedFixture(t)
	envelopes, err := staleTeamEnvelopes(f.db, f.member, false, "", nil)
	if err != nil || len(envelopes) != 0 {
		t.Fatalf("blocked: %v %v", envelopes, err)
	}
	enableTwoFactor(t, f, f.member)
	envelopes, err = staleTeamEnvelopes(f.db, f.member, true, "", nil)
	if err != nil || len(envelopes) != 1 {
		t.Fatalf("unblocked: %v %v", envelopes, err)
	}
	if snap := snapshotJSON(t, f, f.member); len(snap.Vaults) != 1 {
		t.Fatalf("unblocked vaults: %v", snap.Vaults)
	}
}

// The snapshot and the envelopes of one response follow one two-factor decision, even if
// two-factor is confirmed while the response is being built.
func TestPolicyEnvelopesFollowTheResponsesDecision(t *testing.T) {
	f, _ := blockedFixture(t)
	enableTwoFactor(t, f, f.member)
	envelopes, err := staleTeamEnvelopes(f.db, f.member, false, "", nil)
	if err != nil || len(envelopes) != 0 {
		t.Fatalf("envelopes for a team the snapshot marked blocked: %v %v", envelopes, err)
	}
}

func TestPolicyOtherVaultRoutesRefuseBlockedMembers(t *testing.T) {
	f, vault := blockedFixture(t)
	// The blocked member is an admin, so rotation would otherwise be allowed.
	f.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", f.team, f.member).Update("role", "admin")
	f.db.Model(&models.Vault{}).Where("id = ?", vault).Update("rotation_state", "rotation_required")
	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/vaults/" + vault.String() + "/key-envelope"},
		// Stage and commit share rotationVault with the snapshot.
		{http.MethodGet, "/api/v1/vaults/" + vault.String() + "/rotation/snapshot"},
	}
	for _, r := range routes {
		w := f.do(r.method, r.path, f.member, map[string]any{})
		if w.Code != http.StatusLocked {
			t.Fatalf("%s %s: %d %s", r.method, r.path, w.Code, w.Body.String())
		}
	}
	w := f.do(http.MethodGet, "/api/v1/teams/"+f.team.String()+"/vaults", f.member, nil)
	var out struct {
		Data []map[string]any `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK || len(out.Data) != 0 {
		t.Fatalf("vault list: %d %s", w.Code, w.Body.String())
	}
	enableTwoFactor(t, f, f.member)
	if w := f.do(http.MethodGet, "/api/v1/vaults/"+vault.String()+"/key-envelope", f.member, nil); w.Code != http.StatusOK {
		t.Fatalf("unblocked key-envelope: %d %s", w.Code, w.Body.String())
	}
}

func TestPolicyTeamSyncRotationSaysWhy(t *testing.T) {
	f, vault := blockedFixture(t)
	f.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", f.team, f.member).Update("role", "admin")
	f.db.Model(&models.Vault{}).Where("id = ?", vault).Update("rotation_state", "rotation_required")
	payload := map[string]json.RawMessage{
		"expected_key_epoch": json.RawMessage("1"), "expected_revision": json.RawMessage("0"),
		"new_key_epoch": json.RawMessage("2"), "envelopes": json.RawMessage("[]"), "rows": json.RawMessage("[]"),
	}
	ids := map[string]uuid.UUID{"vault_id": vault, "rotation_id": uuid.New()}
	readID := func(key string) (uuid.UUID, bool) { id, ok := ids[key]; return id, ok }
	if _, code := applyTeamVaultRotation(f.db, f.member, "", teamSyncOperation{}, payload, readID, "now"); code != "TWO_FACTOR_REQUIRED" {
		t.Fatalf("code: %s", code)
	}
}

func TestPolicyAuditOnlyOnChange(t *testing.T) {
	f := newTeamFixture(t)
	enableTwoFactor(t, f, f.owner)
	for _, on := range []bool{true, true, false, false} {
		if code, out := f.setPolicy(f.owner, map[string]any{"require_two_factor": on}); code != http.StatusOK {
			t.Fatalf("set %v: %d %v", on, code, out)
		}
	}
	var n int64
	f.db.Model(&models.TeamAuditEvent{}).Where("team_id = ? AND action = ?", f.team, audit.PolicyChanged).Count(&n)
	if n != 2 {
		t.Fatalf("audit events: %d, want 2 (one per real change)", n)
	}
}
