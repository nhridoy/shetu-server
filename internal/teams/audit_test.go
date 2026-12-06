package teams

import (
	"encoding/json"
	"net/http"
	"strconv"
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
	if rows[0].Detail != "Platform" {
		t.Fatalf("create detail = %q", rows[0].Detail)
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
	created := auditRows(t, f, team)
	wantActions(t, created, "team_created", "team_renamed")
	if created[0].Detail != "Offline" {
		t.Fatalf("sync create detail = %q", created[0].Detail)
	}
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
	if status := syncStatus(t, f, f.member, "team.rename", map[string]any{"team_id": f.team, "name": "Mine"}); status != "rejected" {
		t.Fatalf("member sync rename: %q", status)
	}
	var team models.Team
	f.db.First(&team, "id = ?", f.team)
	if team.Name != "Ops" {
		t.Fatalf("team renamed to %q", team.Name)
	}
	if rows := auditRows(t, f, f.team); len(rows) != 0 {
		t.Fatalf("rejected changes were logged: %v", auditActions(rows))
	}
}

type auditPage struct {
	Data struct {
		Events []struct {
			ID        uint   `json:"id"`
			Action    string `json:"action"`
			Detail    string `json:"detail"`
			ItemTable string `json:"item_table"`
			Count     int    `json:"count"`
			Actor     struct {
				ID    uuid.UUID `json:"id"`
				Name  string    `json:"name"`
				Email string    `json:"email"`
			} `json:"actor"`
			Subject *struct {
				ID   uuid.UUID `json:"id"`
				Name string    `json:"name"`
			} `json:"subject"`
		} `json:"events"`
		Next *uint `json:"next"`
	} `json:"data"`
}

func listAudit(t *testing.T, f teamFixture, user uuid.UUID, query string) (int, auditPage) {
	t.Helper()
	w := f.do(http.MethodGet, "/api/v1/teams/"+f.team.String()+"/audit"+query, user, nil)
	var page auditPage
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, page
}

func TestAuditListAccess(t *testing.T) {
	f := newAuditFixture(t)
	admin := uuid.New()
	f.db.Create(&models.User{ID: admin, Email: "admin@example.com", FullName: "Ada"})
	f.db.Create(&models.TeamMember{ID: uuid.New(), TeamID: f.team, UserID: admin, Role: "admin", State: "active"})
	other := uuid.New()
	f.db.Create(&models.TeamAuditEvent{TeamID: f.team, ActorID: f.owner, Action: "team_renamed", Detail: "Ops"})
	f.db.Create(&models.TeamAuditEvent{TeamID: other, ActorID: f.owner, Action: "team_renamed", Detail: "Elsewhere"})
	for _, who := range []uuid.UUID{f.owner, admin} {
		code, page := listAudit(t, f, who, "")
		if code != http.StatusOK || len(page.Data.Events) != 1 || page.Data.Events[0].Detail != "Ops" {
			t.Fatalf("reader %s: %d %+v", who, code, page)
		}
	}
	for _, who := range []uuid.UUID{f.member, f.outsider} {
		if code, _ := listAudit(t, f, who, ""); code != http.StatusForbidden {
			t.Fatalf("%s: %d, want 403", who, code)
		}
	}
	if w := f.do(http.MethodGet, "/api/v1/teams/not-a-team/audit", f.owner, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", w.Code)
	}
}

func TestAuditListPaging(t *testing.T) {
	f := newAuditFixture(t)
	for i := 0; i < 120; i++ {
		f.db.Create(&models.TeamAuditEvent{TeamID: f.team, ActorID: f.owner, Action: "item_created", ItemTable: "hosts"})
	}
	_, first := listAudit(t, f, f.owner, "")
	events := first.Data.Events
	if len(events) != 50 || first.Data.Next == nil || *first.Data.Next != events[49].ID || events[0].ID <= events[49].ID {
		t.Fatalf("first page: %d events, next %v", len(events), first.Data.Next)
	}
	_, second := listAudit(t, f, f.owner, "?before="+strconv.FormatUint(uint64(*first.Data.Next), 10))
	if len(second.Data.Events) != 50 || second.Data.Events[0].ID >= events[49].ID {
		t.Fatalf("second page: %d events", len(second.Data.Events))
	}
	if _, big := listAudit(t, f, f.owner, "?limit=500"); len(big.Data.Events) != 100 {
		t.Fatalf("limit cap: %d", len(big.Data.Events))
	}
}

func TestAuditListPeople(t *testing.T) {
	f := newAuditFixture(t)
	gone := uuid.New()
	f.db.Create(&models.TeamAuditEvent{TeamID: f.team, ActorID: f.owner, Action: "member_removed", SubjectUserID: &f.member})
	f.db.Create(&models.TeamAuditEvent{TeamID: f.team, ActorID: gone, Action: "team_renamed", Detail: "X"})
	code, page := listAudit(t, f, f.owner, "")
	if code != http.StatusOK || len(page.Data.Events) != 2 {
		t.Fatalf("%d %+v", code, page)
	}
	deleted, removed := page.Data.Events[0], page.Data.Events[1]
	if deleted.Actor.ID != gone || deleted.Actor.Name != "" || deleted.Subject != nil {
		t.Fatalf("deleted actor = %+v", deleted)
	}
	if removed.Actor.ID != f.owner || removed.Actor.Email != f.owner.String()+"@example.com" || removed.Actor.Name != "U" ||
		removed.Subject == nil || removed.Subject.ID != f.member || removed.Subject.Name != "U" {
		t.Fatalf("people = %+v", removed)
	}
}

func TestAuditFailureRollsBackSyncOperation(t *testing.T) {
	f := newAuditFixture(t)
	if err := f.db.Migrator().DropTable(&models.TeamAuditEvent{}); err != nil {
		t.Fatal(err)
	}
	op := map[string]any{"operations": []any{map[string]any{
		"operation_id": uuid.New(), "type": "team.rename", "payload": map[string]any{"team_id": f.team, "name": "Renamed"}}}}
	if w := f.do(http.MethodPost, "/api/v1/teams/sync", f.owner, op); w.Code < 500 {
		t.Fatalf("audit failure answered %d %s, want 5xx", w.Code, w.Body.String())
	}
	var team models.Team
	f.db.First(&team, "id = ?", f.team)
	if team.Name != "Ops" {
		t.Fatalf("rename kept without its audit entry: %q", team.Name)
	}
	// Nothing was stored for the operation, so the same operation applies once the log works.
	if err := models.AutoMigrate(f.db); err != nil {
		t.Fatal(err)
	}
	if w := f.do(http.MethodPost, "/api/v1/teams/sync", f.owner, op); w.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", w.Code, w.Body.String())
	}
	f.db.First(&team, "id = ?", f.team)
	if team.Name != "Renamed" || len(auditRows(t, f, f.team)) != 1 {
		t.Fatalf("retry not applied: %q, %d rows", team.Name, len(auditRows(t, f, f.team)))
	}
}

// syncStatus sends one team-sync operation and returns its stored status.
func syncStatus(t *testing.T, f teamFixture, user uuid.UUID, kind string, payload map[string]any) string {
	t.Helper()
	w := f.do(http.MethodPost, "/api/v1/teams/sync", user, map[string]any{"operations": []any{map[string]any{
		"operation_id": uuid.New(), "type": kind, "payload": payload}}})
	var reply struct {
		Data struct {
			Results []struct {
				Status string `json:"status"`
			} `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || len(reply.Data.Results) != 1 {
		t.Fatalf("sync %s: %d %s", kind, w.Code, w.Body.String())
	}
	return reply.Data.Results[0].Status
}

// A team deleted between the permission check and the update must not log a rename.
func TestAuditRenameOfDeletedTeamLogsNothing(t *testing.T) {
	f := newAuditFixture(t)
	f.db.Model(&models.Team{}).Where("id = ?", f.team).Update("deleted_at", "2026-12-06T10:00:00.000Z")
	if w := f.do(http.MethodPatch, "/api/v1/teams/"+f.team.String(), f.owner, map[string]any{"name": "Gone"}); w.Code != http.StatusNotFound {
		t.Fatalf("rename deleted team: %d %s", w.Code, w.Body.String())
	}
	if status := syncStatus(t, f, f.owner, "team.rename", map[string]any{"team_id": f.team, "name": "Gone"}); status != "rejected" {
		t.Fatalf("sync rename deleted team: %q", status)
	}
	if rows := auditRows(t, f, f.team); len(rows) != 0 {
		t.Fatalf("logged: %v", auditActions(rows))
	}
}
