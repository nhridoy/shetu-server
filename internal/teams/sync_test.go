package teams

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	gormsqlite "github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

func TestTeamSyncCreatesIdempotentlyAndScopesSnapshot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	actor, other := uuid.New(), uuid.New()
	if err := db.Create(&models.User{ID: actor, Email: "actor@example.com", FullName: "Actor"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.User{ID: other, Email: "other@example.com", FullName: "Other"}).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	RegisterRoutes(router.Group("/api/v1"), db)
	teamID, operationID := uuid.New(), uuid.New()
	body, _ := json.Marshal(map[string]any{"operations": []any{map[string]any{
		"operation_id": operationID, "type": "team.create", "payload": map[string]any{"team_id": teamID, "name": "Offline Team"},
	}}})
	request := func(user uuid.UUID) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/teams/sync", bytes.NewReader(body))
		req.Header.Set("X-Test-User", user.String())
		req.Header.Set("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		return resp
	}
	first, retry := request(actor), request(actor)
	if first.Code != http.StatusOK || retry.Code != http.StatusOK {
		t.Fatalf("sync status: first=%d %s retry=%d %s", first.Code, first.Body, retry.Code, retry.Body)
	}
	var count int64
	if err := db.Model(&models.Team{}).Where("id = ?", teamID).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("idempotent team count=%d err=%v", count, err)
	}
	if request(other).Code != http.StatusOK {
		t.Fatalf("other account snapshot failed")
	}
	var otherCount int64
	if err := db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", teamID, other).Count(&otherCount).Error; err != nil || otherCount != 0 {
		t.Fatalf("foreign user gained membership: count=%d err=%v", otherCount, err)
	}
}

func TestTeamSyncRejectsOversizedOperationBatch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", uuid.New()); c.Next() })
	RegisterRoutes(router.Group("/api/v1"), db)
	operations := make([]any, 51)
	for i := range operations {
		operations[i] = map[string]any{"operation_id": uuid.New(), "type": "team.create", "payload": map[string]any{}}
	}
	body, _ := json.Marshal(map[string]any{"operations": operations})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/teams/sync", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected bounded batch rejection, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTeamSyncSnapshotIncludesMemberAvatarURL(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	actor := uuid.New()
	if err := db.Create(&models.User{ID: actor, Email: "pic@example.com", FullName: "Pic", AvatarURL: "https://avatars.example.com/p.png"}).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", actor); c.Next() })
	RegisterRoutes(router.Group("/api/v1"), db)
	body, _ := json.Marshal(map[string]any{"operations": []any{map[string]any{
		"operation_id": uuid.New(), "type": "team.create", "payload": map[string]any{"team_id": uuid.New(), "name": "Pics"},
	}}})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/teams/sync", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("sync status %d: %s", resp.Code, resp.Body)
	}

	// Find the snapshot's members wherever the envelope nests them.
	var decoded any
	if err := json.Unmarshal(resp.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	var members []any
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if m, ok := x["members"].([]any); ok && len(m) > 0 {
				members = m
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(decoded)
	if len(members) != 1 {
		t.Fatalf("expected 1 member in snapshot, got %d: %s", len(members), resp.Body)
	}
	if got := members[0].(map[string]any)["avatar_url"]; got != "https://avatars.example.com/p.png" {
		t.Errorf("member avatar_url = %v", got)
	}
}

func TestTeamSyncSnapshotReportsOwnerDeletion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	owner := uuid.New()
	if err := db.Create(&models.User{ID: owner, Email: "own@example.com", FullName: "Own"}).Error; err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", owner); c.Next() })
	RegisterRoutes(router.Group("/api/v1"), db)
	teamID := uuid.New()
	body, _ := json.Marshal(map[string]any{"operations": []any{map[string]any{
		"operation_id": uuid.New(), "type": "team.create", "payload": map[string]any{"team_id": teamID, "name": "Doomed"},
	}}})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/teams/sync", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("sync status %d: %s", resp.Code, resp.Body)
	}

	member := uuid.New()
	if err := db.Create(&models.User{ID: member, Email: "mem@example.com", FullName: "Mem"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.TeamMember{ID: uuid.New(), TeamID: teamID, UserID: member, Role: "member", State: "active"}).Error; err != nil {
		t.Fatal(err)
	}

	teamEntryFor := func(actor uuid.UUID) map[string]any {
		snap, _, _, err := teamSyncSnapshot(db, actor, false, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(snap)
		var decoded struct {
			Teams []map[string]any `json:"teams"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded.Teams) != 1 {
			t.Fatalf("expected 1 team: %v %s", err, raw)
		}
		return decoded.Teams[0]
	}
	teamEntry := func() map[string]any { return teamEntryFor(owner) }

	when := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	if err := db.Model(&models.User{}).Where("id = ?", owner).Update("deletion_scheduled_for", when).Error; err != nil {
		t.Fatal(err)
	}
	entry := teamEntry()
	if got := entry["owner_deletion_scheduled_for"]; got != "2026-12-13T10:00:00Z" {
		t.Errorf("owner_deletion_scheduled_for = %v", got)
	}
	if entry["name"] != "Doomed" || entry["owner_id"] != owner.String() {
		t.Errorf("existing keys changed: %v", entry)
	}
	if got := teamEntryFor(member)["owner_deletion_scheduled_for"]; got != "2026-12-13T10:00:00Z" {
		t.Errorf("member snapshot owner_deletion_scheduled_for = %v", got)
	}

	if err := db.Model(&models.User{}).Where("id = ?", owner).Update("deletion_scheduled_for", nil).Error; err != nil {
		t.Fatal(err)
	}
	if _, ok := teamEntry()["owner_deletion_scheduled_for"]; ok {
		t.Error("key should be absent once cancelled")
	}
}
