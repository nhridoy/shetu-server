package audit

import (
	"testing"
	"time"

	gormsqlite "github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

func openDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	return db
}

// at makes Record stamp the given time.
func at(t *testing.T, when time.Time) {
	t.Helper()
	old := Now
	Now = func() time.Time { return when }
	t.Cleanup(func() { Now = old })
}

func rows(t *testing.T, db *gorm.DB) []models.TeamAuditEvent {
	t.Helper()
	var out []models.TeamAuditEvent
	if err := db.Order("id").Find(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

func itemEvent(team, actor, item uuid.UUID, action string) models.TeamAuditEvent {
	return models.TeamAuditEvent{TeamID: team, ActorID: actor, Action: action, ItemTable: "hosts", ItemID: &item}
}

func TestRecordCoalescesItemUpdates(t *testing.T) {
	db := openDB(t)
	team, actor, item := uuid.New(), uuid.New(), uuid.New()
	start := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	at(t, start)
	if err := Record(db, itemEvent(team, actor, item, ItemUpdated)); err != nil {
		t.Fatal(err)
	}
	at(t, start.Add(5*time.Minute))
	if err := Record(db, itemEvent(team, actor, item, ItemUpdated)); err != nil {
		t.Fatal(err)
	}
	got := rows(t, db)
	if len(got) != 1 || got[0].Count != 2 || !got[0].LastAt.Equal(start.Add(5*time.Minute)) || !got[0].CreatedAt.Equal(start) {
		t.Fatalf("want one row with count 2: %+v", got)
	}
}

func TestRecordStartsNewRowAfterWindow(t *testing.T) {
	db := openDB(t)
	team, actor, item := uuid.New(), uuid.New(), uuid.New()
	start := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	at(t, start)
	_ = Record(db, itemEvent(team, actor, item, ItemUpdated))
	at(t, start.Add(11*time.Minute))
	_ = Record(db, itemEvent(team, actor, item, ItemUpdated))
	if got := rows(t, db); len(got) != 2 {
		t.Fatalf("want 2 rows, got %d", len(got))
	}
}

func TestRecordDoesNotCoalesceOtherActorsOrActions(t *testing.T) {
	db := openDB(t)
	team, actor, other, item := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	at(t, time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	_ = Record(db, itemEvent(team, actor, item, ItemUpdated))
	_ = Record(db, itemEvent(team, other, item, ItemUpdated))
	_ = Record(db, itemEvent(team, actor, item, ItemCreated))
	_ = Record(db, itemEvent(team, actor, item, ItemCreated))
	if got := rows(t, db); len(got) != 4 {
		t.Fatalf("want 4 rows, got %d: %+v", len(got), got)
	}
}

func TestRecordKeepsTablesAndVaultsApart(t *testing.T) {
	db := openDB(t)
	team, actor, item, v1, v2 := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	at(t, time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	host := itemEvent(team, actor, item, ItemUpdated)
	host.VaultID = &v1
	snippet := host
	snippet.ItemTable = "snippets"
	other := host
	other.VaultID = &v2
	for _, e := range []models.TeamAuditEvent{host, snippet, other} {
		if err := Record(db, e); err != nil {
			t.Fatal(err)
		}
	}
	if got := rows(t, db); len(got) != 3 {
		t.Fatalf("want 3 rows, got %d: %+v", len(got), got)
	}
}

// The log pages newest id first, so a merged edit must move up to where its latest edit is.
func TestRecordMovesMergedEditToTop(t *testing.T) {
	db := openDB(t)
	team, actor, item := uuid.New(), uuid.New(), uuid.New()
	start := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	at(t, start)
	_ = Record(db, itemEvent(team, actor, item, ItemUpdated))
	at(t, start.Add(time.Minute))
	_ = Record(db, models.TeamAuditEvent{TeamID: team, ActorID: actor, Action: TeamRenamed, Detail: "X"})
	at(t, start.Add(2*time.Minute))
	_ = Record(db, itemEvent(team, actor, item, ItemUpdated))
	got := rows(t, db)
	if len(got) != 2 || got[0].Action != TeamRenamed || got[1].Action != ItemUpdated || got[1].Count != 2 || !got[1].CreatedAt.Equal(start) {
		t.Fatalf("rows = %+v", got)
	}
}
