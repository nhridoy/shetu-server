package teams

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/audit"
	"github.com/nhridoy/shetu-server/internal/models"
	"github.com/nhridoy/shetu-server/internal/policy"
)

func (f teamFixture) doFrom(ip, method, path string, user uuid.UUID, body any) *httptest.ResponseRecorder {
	encoded, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	req.RemoteAddr = ip + ":40000"
	req.Header.Set("X-Test-User", user.String())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f teamFixture) setAllowedIPs(ip string, user uuid.UUID, list []string) (int, map[string]any) {
	w := f.doFrom(ip, http.MethodPatch, "/api/v1/teams/"+f.team.String(), user, map[string]any{"allowed_ips": list})
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func errorCode(out map[string]any) any {
	if e, ok := out["error"].(map[string]any); ok {
		return e["code"]
	}
	return nil
}

func policyDetails(t *testing.T, f teamFixture) []string {
	t.Helper()
	var events []models.TeamAuditEvent
	f.db.Where("team_id = ? AND action = ?", f.team, audit.PolicyChanged).Order("created_at").Find(&events)
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Detail)
	}
	return out
}

func TestIPPolicyOwnerSetsAndClearsList(t *testing.T) {
	f := newTeamFixture(t)
	const here = "203.0.113.5"
	if code, out := f.setAllowedIPs(here, f.owner, []string{"10.0.0.0/8"}); code != http.StatusConflict || errorCode(out) != "IP_NOT_IN_LIST" {
		t.Fatalf("list without own address: %d %v", code, out)
	}
	if code, out := f.setAllowedIPs(here, f.owner, []string{"nope"}); code != http.StatusBadRequest {
		t.Fatalf("bad entry: %d %v", code, out)
	}
	if code, out := f.setAllowedIPs(here, f.member, []string{here}); code != http.StatusForbidden {
		t.Fatalf("member: %d %v", code, out)
	}
	for range 2 {
		if code, out := f.setAllowedIPs(here, f.owner, []string{here, "10.0.0.0/8"}); code != http.StatusOK {
			t.Fatalf("set: %d %v", code, out)
		}
	}
	var team models.Team
	f.db.First(&team, "id = ?", f.team)
	if team.AllowedIPs != "203.0.113.5/32\n10.0.0.0/8" {
		t.Fatalf("stored: %q", team.AllowedIPs)
	}
	// Clearing never needs the caller's address in the list.
	if code, out := f.setAllowedIPs("198.51.100.1", f.owner, []string{}); code != http.StatusOK {
		t.Fatalf("clear: %d %v", code, out)
	}
	f.db.First(&team, "id = ?", f.team)
	if team.AllowedIPs != "" {
		t.Fatalf("cleared: %q", team.AllowedIPs)
	}
	if got := policyDetails(t, f); len(got) != 2 || got[0] != "allowed_ips=2" || got[1] != "allowed_ips=off" {
		t.Fatalf("audit: %v", got)
	}
}

// ipFixture: f.team allows only 10.0.0.0/8 and has one vault with an envelope for the member.
func ipFixture(t *testing.T) (teamFixture, uuid.UUID) {
	t.Helper()
	f, vault := blockedFixture(t)
	f.db.Model(&models.Team{}).Where("id = ?", f.team).Updates(map[string]any{"require_two_factor": false, "allowed_ips": "10.0.0.0/8"})
	return f, vault
}

func snapshotFrom(t *testing.T, f teamFixture, user uuid.UUID, ip string) (teams, members, vaults []map[string]any) {
	t.Helper()
	snap, _, _, err := teamSyncSnapshot(f.db, user, false, ip, nil)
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
	return out.Teams, out.Members, out.Vaults
}

func TestIPPolicySnapshotAndEnvelopes(t *testing.T) {
	f, _ := ipFixture(t)
	teams, members, vaults := snapshotFrom(t, f, f.member, "198.51.100.1")
	if len(teams) != 1 || teams[0]["blocked"] != policy.IPNotAllowed || len(vaults) != 0 || len(members) != 2 {
		t.Fatalf("outside: %v %v %v", teams, vaults, members)
	}
	if _, sent := teams[0]["allowed_ips"]; sent {
		t.Fatalf("a member got the address list: %v", teams[0])
	}
	if teams, _, vaults := snapshotFrom(t, f, f.member, "10.1.2.3"); teams[0]["blocked"] != nil || len(vaults) != 1 {
		t.Fatalf("inside: %v %v", teams, vaults)
	}
	teams, _, _ = snapshotFrom(t, f, f.owner, "10.1.2.3")
	if list, _ := teams[0]["allowed_ips"].([]any); len(list) != 1 || list[0] != "10.0.0.0/8" {
		t.Fatalf("owner list: %v", teams[0])
	}
	if envelopes, err := staleTeamEnvelopes(f.db, f.member, false, "198.51.100.1", nil); err != nil || len(envelopes) != 0 {
		t.Fatalf("envelopes outside: %v %v", envelopes, err)
	}
	if envelopes, err := staleTeamEnvelopes(f.db, f.member, false, "10.1.2.3", nil); err != nil || len(envelopes) != 1 {
		t.Fatalf("envelopes inside: %v %v", envelopes, err)
	}
}

func TestIPPolicyVaultRoutes(t *testing.T) {
	f, vault := ipFixture(t)
	w := f.doFrom("198.51.100.1", http.MethodGet, "/api/v1/vaults/"+vault.String()+"/key-envelope", f.member, nil)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusLocked || errorCode(out) != "IP_NOT_ALLOWED" {
		t.Fatalf("key-envelope outside: %d %s", w.Code, w.Body.String())
	}
	w = f.doFrom("198.51.100.1", http.MethodGet, "/api/v1/teams/"+f.team.String()+"/vaults", f.member, nil)
	var list struct {
		Data []map[string]any `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != http.StatusOK || len(list.Data) != 0 {
		t.Fatalf("vault list outside: %d %s", w.Code, w.Body.String())
	}
	if w := f.doFrom("10.1.2.3", http.MethodGet, "/api/v1/vaults/"+vault.String()+"/key-envelope", f.member, nil); w.Code != http.StatusOK {
		t.Fatalf("key-envelope inside: %d %s", w.Code, w.Body.String())
	}
}

func TestIPPolicyTeamSyncRotationSaysWhy(t *testing.T) {
	f, vault := ipFixture(t)
	f.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", f.team, f.member).Update("role", "admin")
	f.db.Model(&models.Vault{}).Where("id = ?", vault).Update("rotation_state", "rotation_required")
	payload := map[string]json.RawMessage{
		"expected_key_epoch": json.RawMessage("1"), "expected_revision": json.RawMessage("0"),
		"new_key_epoch": json.RawMessage("2"), "envelopes": json.RawMessage("[]"), "rows": json.RawMessage("[]"),
	}
	ids := map[string]uuid.UUID{"vault_id": vault, "rotation_id": uuid.New()}
	readID := func(key string) (uuid.UUID, bool) { id, ok := ids[key]; return id, ok }
	if _, code := applyTeamVaultRotation(f.db, f.member, "198.51.100.1", teamSyncOperation{}, payload, readID, "now"); code != "IP_NOT_ALLOWED" {
		t.Fatalf("code: %s", code)
	}
}
