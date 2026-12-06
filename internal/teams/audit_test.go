package teams

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
)

const auditPublicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"

// newAuditFixture is newTeamFixture with identity keys, so invites and vault grants work.
func newAuditFixture(t *testing.T) teamFixture {
	t.Helper()
	f := newTeamFixture(t)
	key := auditPublicKey
	if err := f.db.Model(&models.User{}).Where("1 = 1").Update("public_key", &key).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func auditRows(t *testing.T, f teamFixture, team uuid.UUID) []models.TeamAuditEvent {
	t.Helper()
	var rows []models.TeamAuditEvent
	if err := f.db.Where("team_id = ?", team).Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func auditActions(rows []models.TeamAuditEvent) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Action
	}
	return out
}

func wantActions(t *testing.T, rows []models.TeamAuditEvent, want ...string) {
	t.Helper()
	got := auditActions(rows)
	if len(got) != len(want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("actions = %v, want %v", got, want)
		}
	}
}

func mustCode(t *testing.T, what string, code int, w interface {
	Result() *http.Response
}, body string) {
	t.Helper()
	if got := w.Result().StatusCode; got != code {
		t.Fatalf("%s: %d %s", what, got, body)
	}
}

func fingerprint(t *testing.T) string {
	t.Helper()
	fp, err := FingerprintPublicKey(auditPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestAuditTeamAndMemberRoutes(t *testing.T) {
	f := newAuditFixture(t)
	w := f.do(http.MethodPost, "/api/v1/teams", f.owner, map[string]any{"name": "Platform"})
	mustCode(t, "create", http.StatusCreated, w, w.Body.String())
	var created struct {
		Data models.Team `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	team := created.Data.ID.String()

	w = f.do(http.MethodPatch, "/api/v1/teams/"+team, f.owner, map[string]any{"name": " Platform Ops "})
	mustCode(t, "rename", http.StatusOK, w, w.Body.String())

	w = f.do(http.MethodPost, "/api/v1/teams/"+team+"/invites", f.owner, map[string]any{
		"email": f.outsider.String() + "@example.com", "role": "admin", "recipient_fingerprint": fingerprint(t), "envelopes": []any{}})
	mustCode(t, "invite", http.StatusCreated, w, w.Body.String())
	var invite struct {
		Data models.TeamInvite `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &invite)

	w = f.do(http.MethodPost, "/api/v1/teams/invites/"+invite.Data.ID.String()+"/accept", f.outsider, nil)
	mustCode(t, "accept", http.StatusOK, w, w.Body.String())
	w = f.do(http.MethodPatch, "/api/v1/teams/"+team+"/members/"+f.outsider.String(), f.owner, map[string]any{"role": "member"})
	mustCode(t, "role", http.StatusOK, w, w.Body.String())
	w = f.do(http.MethodDelete, "/api/v1/teams/"+team+"/members/"+f.outsider.String(), f.owner, nil)
	if w.Code >= 300 {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}

	rows := auditRows(t, f, created.Data.ID)
	wantActions(t, rows, "team_created", "team_renamed", "invite_sent", "invite_accepted", "member_role_changed", "member_removed")
	for i, r := range rows {
		wantActor := f.owner
		if r.Action == "invite_accepted" {
			wantActor = f.outsider
		}
		if r.ActorID != wantActor {
			t.Fatalf("row %d (%s) actor = %s", i, r.Action, r.ActorID)
		}
	}
	if rows[1].Detail != "Platform Ops" {
		t.Fatalf("rename detail = %q", rows[1].Detail)
	}
	if rows[2].Detail != "admin" || rows[2].SubjectUserID == nil || *rows[2].SubjectUserID != f.outsider {
		t.Fatalf("invite row = %+v", rows[2])
	}
	if rows[4].Detail != "member" || rows[4].SubjectUserID == nil || *rows[4].SubjectUserID != f.outsider {
		t.Fatalf("role row = %+v", rows[4])
	}
	if rows[5].SubjectUserID == nil || *rows[5].SubjectUserID != f.outsider {
		t.Fatalf("remove row = %+v", rows[5])
	}
}

func TestAuditInviteRevokedAndDeclined(t *testing.T) {
	f := newAuditFixture(t)
	team := f.team.String()
	invite := func() uuid.UUID {
		w := f.do(http.MethodPost, "/api/v1/teams/"+team+"/invites", f.owner, map[string]any{
			"email": f.outsider.String() + "@example.com", "role": "member", "recipient_fingerprint": fingerprint(t), "envelopes": []any{}})
		mustCode(t, "invite", http.StatusCreated, w, w.Body.String())
		var reply struct {
			Data models.TeamInvite `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &reply)
		return reply.Data.ID
	}
	first := invite()
	if w := f.do(http.MethodDelete, "/api/v1/teams/"+team+"/invites/"+first.String(), f.owner, nil); w.Code >= 300 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	second := invite()
	if w := f.do(http.MethodPost, "/api/v1/teams/invites/"+second.String()+"/decline", f.outsider, nil); w.Code >= 300 {
		t.Fatalf("decline: %d %s", w.Code, w.Body.String())
	}
	rows := auditRows(t, f, f.team)
	wantActions(t, rows, "invite_sent", "invite_revoked", "invite_sent", "invite_declined")
	if rows[1].SubjectUserID == nil || *rows[1].SubjectUserID != f.outsider || rows[1].ActorID != f.owner {
		t.Fatalf("revoke row = %+v", rows[1])
	}
	if rows[3].ActorID != f.outsider {
		t.Fatalf("decline row = %+v", rows[3])
	}
}

func TestAuditMemberLeft(t *testing.T) {
	f := newAuditFixture(t)
	w := f.do(http.MethodDelete, "/api/v1/teams/"+f.team.String()+"/members/"+f.member.String(), f.member, nil)
	if w.Code >= 300 {
		t.Fatalf("leave: %d %s", w.Code, w.Body.String())
	}
	rows := auditRows(t, f, f.team)
	wantActions(t, rows, "member_left")
	if rows[0].ActorID != f.member || rows[0].SubjectUserID != nil {
		t.Fatalf("left row = %+v", rows[0])
	}
}

func createAuditVault(t *testing.T, f teamFixture, vaultID uuid.UUID) {
	t.Helper()
	fp := fingerprint(t)
	var envelopes []models.VaultKeyEnvelope
	for _, u := range []uuid.UUID{f.owner, f.member} {
		envelopes = append(envelopes, models.VaultKeyEnvelope{VaultID: vaultID, TeamID: f.team, Epoch: 1, RecipientUserID: u,
			RecipientFingerprint: fp, Version: 1, EphemeralPublicKey: auditPublicKey, Nonce: "nonce", Ciphertext: "ciphertext"})
	}
	w := f.do(http.MethodPost, "/api/v1/teams/"+f.team.String()+"/vaults", f.owner, map[string]any{"id": vaultID, "name": "Shared", "envelopes": envelopes})
	mustCode(t, "vault create", http.StatusCreated, w, w.Body.String())
}

func TestAuditVaultRoutes(t *testing.T) {
	f := newAuditFixture(t)
	vaultID := uuid.New()
	createAuditVault(t, f, vaultID)
	path := "/api/v1/teams/" + f.team.String() + "/vaults/" + vaultID.String()
	if w := f.do(http.MethodPatch, path, f.owner, map[string]any{"name": "Prod"}); w.Code >= 300 {
		t.Fatalf("vault rename: %d %s", w.Code, w.Body.String())
	}
	if w := f.do(http.MethodDelete, path, f.owner, nil); w.Code >= 300 {
		t.Fatalf("vault delete: %d %s", w.Code, w.Body.String())
	}
	rows := auditRows(t, f, f.team)
	wantActions(t, rows, "vault_created", "vault_renamed", "vault_deleted")
	for _, r := range rows {
		if r.VaultID == nil || *r.VaultID != vaultID || r.ActorID != f.owner {
			t.Fatalf("vault row = %+v", r)
		}
	}
}

func TestAuditTeamSyncOperations(t *testing.T) {
	f := newAuditFixture(t)
	team := uuid.New()
	sync := func(kind string, payload map[string]any) {
		t.Helper()
		w := f.do(http.MethodPost, "/api/v1/teams/sync", f.owner, map[string]any{"operations": []any{map[string]any{
			"operation_id": uuid.New(), "type": kind, "payload": payload}}})
		if w.Code >= 300 {
			t.Fatalf("%s: %d %s", kind, w.Code, w.Body.String())
		}
	}
	sync("team.create", map[string]any{"team_id": team, "name": "Offline"})
	sync("team.rename", map[string]any{"team_id": team, "name": "Offline Ops"})
	sync("member.role", map[string]any{"team_id": f.team, "user_id": f.member, "role": "admin"})
	sync("member.remove", map[string]any{"team_id": f.team, "user_id": f.member})
	wantActions(t, auditRows(t, f, team), "team_created", "team_renamed")
	rows := auditRows(t, f, f.team)
	wantActions(t, rows, "member_role_changed", "member_removed")
	if rows[0].Detail != "admin" || rows[1].SubjectUserID == nil || *rows[1].SubjectUserID != f.member {
		t.Fatalf("sync member rows = %+v", rows)
	}
}

func TestAuditNothingOnRejectedMutation(t *testing.T) {
	f := newAuditFixture(t)
	path := "/api/v1/teams/" + f.team.String()
	if w := f.do(http.MethodPatch, path, f.member, map[string]any{"name": "Mine"}); w.Code != http.StatusForbidden {
		t.Fatalf("member rename: %d", w.Code)
	}
	if w := f.do(http.MethodPatch, path, f.owner, map[string]any{"name": "  "}); w.Code != http.StatusBadRequest {
		t.Fatalf("empty rename: %d", w.Code)
	}
	w := f.do(http.MethodPost, "/api/v1/teams/sync", f.member, map[string]any{"operations": []any{map[string]any{
		"operation_id": uuid.New(), "type": "team.rename", "payload": map[string]any{"team_id": f.team, "name": "Mine"}}}})
	if w.Code >= 500 {
		t.Fatalf("sync rename: %d %s", w.Code, w.Body.String())
	}
	if rows := auditRows(t, f, f.team); len(rows) != 0 {
		t.Fatalf("rejected changes were logged: %v", auditActions(rows))
	}
}
