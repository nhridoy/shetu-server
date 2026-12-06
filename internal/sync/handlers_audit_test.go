package sync

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/config"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

type auditServer struct {
	db            *gorm.DB
	router        *gin.Engine
	cfg           *config.Config
	owner, device uuid.UUID
	vaultID, team uuid.UUID
	shared        bool
}

// newAuditServer is the sync test server; shared turns its vault into a team vault.
func newAuditServer(t *testing.T, shared bool) auditServer {
	t.Helper()
	db, router, cfg, owner, _, vaultID := syncTestServer(t)
	s := auditServer{db: db, router: router, cfg: cfg, owner: owner, device: uuid.New(), vaultID: vaultID, shared: shared}
	if !shared {
		return s
	}
	s.team = uuid.New()
	if err := db.Create(&models.Team{ID: s.team, OwnerID: owner, Name: "Ops"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.TeamMember{ID: uuid.New(), TeamID: s.team, UserID: owner, Role: "owner", State: "active"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.Vault{}).Where("id = ?", vaultID).Updates(map[string]any{"team_id": s.team, "key_epoch": 1, "kind": "team"}).Error; err != nil {
		t.Fatal(err)
	}
	return s
}

// push sends one record and returns its fate.
func (s auditServer) push(t *testing.T, table string, id, opID uuid.UUID, edited string, deleted bool) string {
	t.Helper()
	record := map[string]any{
		"id": id.String(), "vault_id": s.vaultID.String(), "revision": 1,
		"created_at": "2026-12-06T10:00:00.000Z", "updated_at": edited, "edited_at": edited,
		"device_id": s.device.String(), "operation_id": opID.String(), "name": "Office", "sort_order": 0,
		"data": encryptedData(table),
	}
	if s.shared {
		record["data"] = teamCiphertext(table, s.vaultID, 1)
	}
	if deleted {
		record["deleted_at"] = edited
	}
	body := map[string]any{"vault_id": s.vaultID.String(), "device_id": s.device.String(),
		"operations": []any{map[string]any{"operation_id": opID.String(), "table": table, "record": record}}}
	w := syncRequest(t, s.router, s.cfg, s.owner, s.device, "/api/v1/sync/push", body)
	if w.Code != http.StatusOK {
		t.Fatalf("push %s: %d %s", table, w.Code, w.Body.String())
	}
	var reply struct {
		Results []struct {
			Fate string `json:"fate"`
		} `json:"results"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if len(reply.Results) != 1 {
		t.Fatalf("push results: %s", w.Body.String())
	}
	return reply.Results[0].Fate
}

func (s auditServer) rows(t *testing.T) []models.TeamAuditEvent {
	t.Helper()
	var rows []models.TeamAuditEvent
	if err := s.db.Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestPushAuditCreateUpdateDelete(t *testing.T) {
	s := newAuditServer(t, true)
	host := uuid.New()
	s.push(t, "hosts", host, uuid.New(), "2026-12-06T10:00:00.000Z", false)
	s.push(t, "hosts", host, uuid.New(), "2026-12-06T10:01:00.000Z", false)
	s.push(t, "hosts", host, uuid.New(), "2026-12-06T10:02:00.000Z", true)
	rows := s.rows(t)
	want := []string{"item_created", "item_updated", "item_deleted"}
	if len(rows) != len(want) {
		t.Fatalf("rows = %+v", rows)
	}
	for i, r := range rows {
		if r.Action != want[i] || r.TeamID != s.team || r.ActorID != s.owner || r.ItemTable != "hosts" ||
			r.ItemID == nil || *r.ItemID != host || r.VaultID == nil || *r.VaultID != s.vaultID {
			t.Fatalf("row %d = %+v", i, r)
		}
	}
}

func TestPushAuditSkipsDuplicateAndSuperseded(t *testing.T) {
	s := newAuditServer(t, true)
	host, op := uuid.New(), uuid.New()
	s.push(t, "hosts", host, op, "2026-12-06T10:05:00.000Z", false)
	if fate := s.push(t, "hosts", host, op, "2026-12-06T10:05:00.000Z", false); fate != "duplicate" {
		t.Fatalf("replay fate = %q", fate)
	}
	if fate := s.push(t, "hosts", host, uuid.New(), "2026-12-06T10:00:00.000Z", false); fate != "superseded" {
		t.Fatalf("stale fate = %q", fate)
	}
	if rows := s.rows(t); len(rows) != 1 || rows[0].Action != "item_created" {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestPushAuditSkipsPersonalVaultsAndOtherTables(t *testing.T) {
	personal := newAuditServer(t, false)
	personal.push(t, "hosts", uuid.New(), uuid.New(), "2026-12-06T10:00:00.000Z", false)
	if rows := personal.rows(t); len(rows) != 0 {
		t.Fatalf("personal vault logged: %+v", rows)
	}
	shared := newAuditServer(t, true)
	shared.push(t, "workspaces", uuid.New(), uuid.New(), "2026-12-06T10:00:00.000Z", false)
	if rows := shared.rows(t); len(rows) != 0 {
		t.Fatalf("workspace logged: %+v", rows)
	}
}
