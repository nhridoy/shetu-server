package teams

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/audit"
	"github.com/nhridoy/shetu-server/internal/models"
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
