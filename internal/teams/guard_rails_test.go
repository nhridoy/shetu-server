package teams

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
)

func (f teamFixture) patchTeam(user uuid.UUID, body map[string]any) (int, map[string]any) {
	w := f.doFrom("192.0.2.1", http.MethodPatch, "/api/v1/teams/"+f.team.String(), user, body)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestGuardRailsOwnerSetsAndClears(t *testing.T) {
	f := newTeamFixture(t)
	on := map[string]any{
		"keys_only":          true,
		"require_jump_host":  true,
		"block_export":       true,
		"restrict_forwards":  true,
		"forward_allow_list": []string{"DB.internal:5432", "10.0.0.7:*"},
	}
	if code, out := f.patchTeam(f.member, on); code != http.StatusForbidden {
		t.Fatalf("member: %d %v", code, out)
	}
	if code, out := f.patchTeam(f.owner, map[string]any{"forward_allow_list": []string{"db"}}); code != http.StatusBadRequest {
		t.Fatalf("bad entry: %d %v", code, out)
	}
	for range 2 {
		if code, out := f.patchTeam(f.owner, on); code != http.StatusOK {
			t.Fatalf("set: %d %v", code, out)
		}
	}
	var team models.Team
	f.db.First(&team, "id = ?", f.team)
	if !team.KeysOnly || !team.RequireJumpHost || !team.BlockExport || !team.RestrictForwards || team.ForwardAllowList != "db.internal:5432\n10.0.0.7:*" {
		t.Fatalf("stored: %+v", team)
	}
	// Lifting the restriction keeps the list; editing it while lifted is still recorded.
	if code, out := f.patchTeam(f.owner, map[string]any{"restrict_forwards": false}); code != http.StatusOK {
		t.Fatalf("lift: %d %v", code, out)
	}
	f.db.First(&team, "id = ?", f.team)
	if team.RestrictForwards || team.ForwardAllowList != "db.internal:5432\n10.0.0.7:*" {
		t.Fatalf("lifted: %+v", team)
	}
	if code, out := f.patchTeam(f.owner, map[string]any{"forward_allow_list": []string{"db:22"}, "restrict_forwards": false}); code != http.StatusOK {
		t.Fatalf("edit while lifted: %d %v", code, out)
	}
	f.db.First(&team, "id = ?", f.team)
	if team.RestrictForwards || team.ForwardAllowList != "db:22" {
		t.Fatalf("edited while lifted: %+v", team)
	}
	// Restricting with an empty list allows no forwards.
	if code, out := f.patchTeam(f.owner, map[string]any{"forward_allow_list": []string{}}); code != http.StatusOK {
		t.Fatalf("empty list: %d %v", code, out)
	}
	f.db.First(&team, "id = ?", f.team)
	if !team.RestrictForwards || team.ForwardAllowList != "" {
		t.Fatalf("empty list stored: %+v", team)
	}
	off := map[string]any{"keys_only": false, "require_jump_host": false, "block_export": false, "restrict_forwards": false}
	if code, out := f.patchTeam(f.owner, off); code != http.StatusOK {
		t.Fatalf("clear: %d %v", code, out)
	}
	f.db.First(&team, "id = ?", f.team)
	if team.KeysOnly || team.RequireJumpHost || team.BlockExport || team.RestrictForwards {
		t.Fatalf("cleared: %+v", team)
	}
	want := []string{
		"keys_only=on", "require_jump_host=on", "block_export=on", "forwards=2",
		"forwards=off", "forward_list=1", "forwards=0",
		"keys_only=off", "require_jump_host=off", "block_export=off", "forwards=off",
	}
	if got := policyDetails(t, f); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("audit: %v", got)
	}
}

func TestGuardRailsReachEveryMember(t *testing.T) {
	f := newTeamFixture(t)
	f.db.Model(&models.Team{}).Where("id = ?", f.team).Updates(map[string]any{
		"keys_only": true, "require_jump_host": true, "block_export": true,
		"restrict_forwards": true, "forward_allow_list": "db.internal:5432",
	})
	teams, _, _ := snapshotFrom(t, f, f.member, "192.0.2.1")
	got := teams[0]
	if got["keys_only"] != true || got["require_jump_host"] != true || got["block_export"] != true || got["restrict_forwards"] != true {
		t.Fatalf("flags: %v", got)
	}
	if list, _ := got["forward_allow_list"].([]any); len(list) != 1 || list[0] != "db.internal:5432" {
		t.Fatalf("list: %v", got)
	}
	// Not restricted: no list on the wire, even if one is stored.
	f.db.Model(&models.Team{}).Where("id = ?", f.team).Update("restrict_forwards", false)
	teams, _, _ = snapshotFrom(t, f, f.member, "192.0.2.1")
	if _, sent := teams[0]["forward_allow_list"]; sent {
		t.Fatalf("list sent to a member while unrestricted: %v", teams[0])
	}
	// Managers still see it, so turning the limit back on shows what it will enforce.
	teams, _, _ = snapshotFrom(t, f, f.owner, "192.0.2.1")
	if list, _ := teams[0]["forward_allow_list"].([]any); len(list) != 1 {
		t.Fatalf("owner list while unrestricted: %v", teams[0])
	}
}

func TestTeamPatchBodyIsCapped(t *testing.T) {
	f := newTeamFixture(t)
	huge := map[string]any{"forward_allow_list": []string{strings.Repeat("a", 100<<10) + ":22"}}
	if code, out := f.patchTeam(f.owner, huge); code != http.StatusRequestEntityTooLarge || out["error"].(map[string]any)["code"] != "BODY_TOO_LARGE" {
		t.Fatalf("huge body: %d", code)
	}
}
