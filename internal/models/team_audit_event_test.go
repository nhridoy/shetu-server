package models

import (
	"reflect"
	"testing"
)

// The read pages by (team_id, id) and coalescing looks up one item's rows; both run on
// every request, the latter under the global push lock.
func TestTeamAuditIndexes(t *testing.T) {
	db := setupTestDB(t)
	if err := AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	columns := func(index string) []string {
		var rows []struct{ Name string }
		if err := db.Raw("SELECT name FROM pragma_index_info(?) ORDER BY seqno", index).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		out := make([]string, len(rows))
		for i, r := range rows {
			out[i] = r.Name
		}
		return out
	}
	if got := columns("idx_team_audit_team_id"); !reflect.DeepEqual(got, []string{"team_id", "id"}) {
		t.Fatalf("idx_team_audit_team_id = %v, want [team_id id]", got)
	}
	if got := columns("idx_team_audit_item"); !reflect.DeepEqual(got, []string{"team_id", "item_id"}) {
		t.Fatalf("idx_team_audit_item = %v, want [team_id item_id]", got)
	}
}
