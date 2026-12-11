package teams

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/live"
	"github.com/nhridoy/shetu-server/internal/live/livetest"
	"github.com/nhridoy/shetu-server/internal/models"
)

type presenceFixture struct {
	teamFixture
	hub        *live.Hub
	vault      uuid.UUID // in f.team
	otherVault uuid.UUID // in a team only the outsider is in
}

func newPresenceFixture(t *testing.T) presenceFixture {
	t.Helper()
	f := presenceFixture{teamFixture: newTeamFixture(t), vault: uuid.New(), otherVault: uuid.New()}
	f.hub = livetest.UseHub(t)
	WatchPresence(f.db, f.hub)
	other := uuid.New()
	f.db.Create(&models.Team{ID: other, OwnerID: f.outsider, Name: "Other"})
	f.db.Create(&models.TeamMember{ID: uuid.New(), TeamID: other, UserID: f.outsider, Role: "owner", State: "active"})
	for _, v := range []struct {
		id, team, owner uuid.UUID
	}{{f.vault, f.team, f.owner}, {f.otherVault, other, f.outsider}} {
		team := v.team
		if err := f.db.Create(&models.Vault{ID: v.id, OwnerID: v.owner, TeamID: &team, Kind: "team", Name: "V"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f presenceFixture) report(user uuid.UUID, device string, body any) *httptest.ResponseRecorder {
	encoded, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/me/presence", bytes.NewReader(encoded))
	req.Header.Set("X-Test-User", user.String())
	req.Header.Set("X-Test-Device", device)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

type memberPresence struct {
	UserID uuid.UUID      `json:"user_id"`
	Online bool           `json:"online"`
	Hosts  []live.HostRef `json:"hosts"`
}

func (f presenceFixture) presence(t *testing.T, viewer uuid.UUID) (int, map[uuid.UUID]memberPresence) {
	t.Helper()
	w := f.do(http.MethodGet, "/api/v1/teams/"+f.team.String()+"/presence", viewer, nil)
	out := map[uuid.UUID]memberPresence{}
	if w.Code == http.StatusOK {
		var page struct {
			Data []memberPresence `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, m := range page.Data {
			out[m.UserID] = m
		}
	}
	return w.Code, out
}

func hostsBody(visible bool, refs ...live.HostRef) map[string]any {
	if refs == nil {
		refs = []live.HostRef{}
	}
	return map[string]any{"visible": visible, "hosts": refs}
}

func TestPresenceReportAndList(t *testing.T) {
	f := newPresenceFixture(t)
	livetest.Listen(t, f.hub, f.member, "m1")
	w := f.report(f.member, "m1", hostsBody(true,
		live.HostRef{VaultID: f.vault, ItemID: "web"},
		live.HostRef{VaultID: f.otherVault, ItemID: "foreign"},
	))
	mustCode(t, "report", http.StatusNoContent, w, w.Body.String())

	code, got := f.presence(t, f.owner)
	if code != http.StatusOK {
		t.Fatalf("list: %d", code)
	}
	m := got[f.member]
	if !m.Online || len(m.Hosts) != 1 || m.Hosts[0].ItemID != "web" {
		t.Fatalf("member: %+v (a vault of a team the member isn't in must be dropped)", m)
	}
	if o := got[f.owner]; o.Online || len(o.Hosts) != 0 {
		t.Fatalf("owner never reported: %+v", o)
	}
	if _, ok := got[f.outsider]; ok {
		t.Fatal("non-members are not listed")
	}
}

func TestPresenceListOnlyShowsThisTeamsVaults(t *testing.T) {
	f := newPresenceFixture(t)
	// The outsider joins f.team too, and reports hosts in both teams' vaults.
	f.db.Create(&models.TeamMember{ID: uuid.New(), TeamID: f.team, UserID: f.outsider, Role: "member", State: "active"})
	livetest.Listen(t, f.hub, f.outsider, "o1")
	f.report(f.outsider, "o1", hostsBody(true,
		live.HostRef{VaultID: f.vault, ItemID: "web"},
		live.HostRef{VaultID: f.otherVault, ItemID: "secret"},
	))
	_, got := f.presence(t, f.member)
	if m := got[f.outsider]; !m.Online || len(m.Hosts) != 1 || m.Hosts[0].ItemID != "web" {
		t.Fatalf("hosts from another team's vault leaked: %+v", m)
	}
}

func TestPresenceListNeedsMembership(t *testing.T) {
	f := newPresenceFixture(t)
	if code, _ := f.presence(t, f.outsider); code != http.StatusForbidden {
		t.Fatalf("outsider: %d", code)
	}
}

func TestPresenceReportValidation(t *testing.T) {
	f := newPresenceFixture(t)
	many := make([]live.HostRef, 51)
	for i := range many {
		many[i] = live.HostRef{VaultID: f.vault, ItemID: "h"}
	}
	w := f.report(f.member, "m1", hostsBody(true, many...))
	mustCode(t, "51 hosts", http.StatusBadRequest, w, w.Body.String())
	w = f.report(f.member, "m1", hostsBody(true, live.HostRef{VaultID: f.vault, ItemID: strings.Repeat("x", 65)}))
	mustCode(t, "long id", http.StatusBadRequest, w, w.Body.String())
	w = f.report(f.member, "m1", hostsBody(true, live.HostRef{VaultID: f.vault, ItemID: ""}))
	mustCode(t, "empty id", http.StatusBadRequest, w, w.Body.String())
}

func TestPresenceHiddenDevice(t *testing.T) {
	f := newPresenceFixture(t)
	livetest.Listen(t, f.hub, f.member, "m1")
	f.report(f.member, "m1", hostsBody(false, live.HostRef{VaultID: f.vault, ItemID: "web"}))
	if _, got := f.presence(t, f.owner); got[f.member].Online || len(got[f.member].Hosts) != 0 {
		t.Fatalf("hidden device shown: %+v", got[f.member])
	}
}

func TestPresenceSignalsTeammatesNotChanged(t *testing.T) {
	f := newPresenceFixture(t)
	owner := livetest.Listen(t, f.hub, f.owner, "o")
	outsider := livetest.Listen(t, f.hub, f.outsider, "x")
	livetest.Listen(t, f.hub, f.member, "m1")
	f.report(f.member, "m1", hostsBody(true))
	if k, _ := livetest.Received(owner); len(k) != 1 || k[0] != live.KindPresence {
		t.Fatalf("teammate should get one presence signal (and no sync signal): %v", k)
	}
	if k, _ := livetest.Received(outsider); len(k) != 0 {
		t.Fatalf("outsider notified: %v", k)
	}
}

func TestPresenceNoTeamNoSignal(t *testing.T) {
	f := newPresenceFixture(t)
	loner := uuid.New()
	f.db.Create(&models.User{ID: loner, Email: "loner@example.com", FullName: "L"})
	self := livetest.Listen(t, f.hub, loner, "l2")
	livetest.Listen(t, f.hub, loner, "l1")
	w := f.report(loner, "l1", hostsBody(true))
	mustCode(t, "report", http.StatusNoContent, w, w.Body.String())
	if k, _ := livetest.Received(self); len(k) != 0 {
		t.Fatalf("a user in no team signals nobody: %v", k)
	}
}

func TestPresenceListSkipsDeletedVaults(t *testing.T) {
	f := newPresenceFixture(t)
	livetest.Listen(t, f.hub, f.member, "m1")
	f.report(f.member, "m1", hostsBody(true, live.HostRef{VaultID: f.vault, ItemID: "web"}))
	if _, got := f.presence(t, f.owner); len(got[f.member].Hosts) != 1 {
		t.Fatalf("before deletion the host is listed: %+v", got[f.member])
	}
	if err := f.db.Model(&models.Vault{}).Where("id = ?", f.vault).Update("deleted_at", "2026-12-11T00:00:00.000Z").Error; err != nil {
		t.Fatal(err)
	}
	if _, got := f.presence(t, f.owner); !got[f.member].Online || len(got[f.member].Hosts) != 0 {
		t.Fatalf("a host in a deleted vault is still listed: %+v", got[f.member])
	}
}

func TestPresenceReportBodyLimit(t *testing.T) {
	f := newPresenceFixture(t)
	body := map[string]any{"visible": true, "hosts": []live.HostRef{}, "pad": strings.Repeat("x", 20<<10)}
	w := f.report(f.member, "m1", body)
	mustCode(t, "oversized body", http.StatusRequestEntityTooLarge, w, w.Body.String())
}

func TestPresenceNeedsARealDeviceID(t *testing.T) {
	f := newPresenceFixture(t)
	for _, device := range []string{"", "default"} {
		w := f.report(f.member, device, hostsBody(true))
		mustCode(t, "device "+device, http.StatusBadRequest, w, w.Body.String())
	}
}

// closeDB makes every later query fail.
func closeDB(t *testing.T, f presenceFixture) {
	t.Helper()
	sqlDB, err := f.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.Close()
}

func TestPresenceHideWorksWithoutTheDatabase(t *testing.T) {
	f := newPresenceFixture(t)
	livetest.Listen(t, f.hub, f.member, "m1")
	f.report(f.member, "m1", hostsBody(true, live.HostRef{VaultID: f.vault, ItemID: "web"}))
	closeDB(t, f)
	w := f.report(f.member, "m1", hostsBody(false, live.HostRef{VaultID: f.vault, ItemID: "web"}))
	mustCode(t, "hide", http.StatusNoContent, w, w.Body.String())
	if online, hosts := f.hub.Presence.Snapshot(f.member); online || len(hosts) != 0 {
		t.Fatalf("still visible after hiding: online=%v hosts=%v", online, hosts)
	}
}

func TestPresenceLookupFailureKeepsLastReport(t *testing.T) {
	f := newPresenceFixture(t)
	livetest.Listen(t, f.hub, f.member, "m1")
	f.report(f.member, "m1", hostsBody(true, live.HostRef{VaultID: f.vault, ItemID: "web"}))
	closeDB(t, f)
	w := f.report(f.member, "m1", hostsBody(true, live.HostRef{VaultID: f.vault, ItemID: "db"}))
	mustCode(t, "lookup failure", http.StatusInternalServerError, w, w.Body.String())
	if _, hosts := f.hub.Presence.Snapshot(f.member); len(hosts) != 1 || hosts[0].ItemID != "web" {
		t.Fatalf("a failed lookup must not replace the last report: %v", hosts)
	}
}
