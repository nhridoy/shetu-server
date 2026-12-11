package policy

import (
	"testing"
	"time"

	gormsqlite "github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

func TestBlocked(t *testing.T) {
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	user, open, strict := uuid.New(), uuid.New(), uuid.New()
	db.Create(&models.User{ID: user, Email: "u@example.com"})
	db.Create(&models.Team{ID: open, OwnerID: user, Name: "Open"})
	db.Create(&models.Team{ID: strict, OwnerID: user, Name: "Strict", RequireTwoFactor: true})
	check := func(team uuid.UUID, want string) {
		t.Helper()
		if got, err := Blocked(db, team, user); err != nil || got != want {
			t.Fatalf("team %s: %q %v, want %q", team, got, err, want)
		}
	}
	check(open, "")
	check(strict, TwoFactorRequired)
	// A team that no longer exists is not this rule's business.
	check(uuid.New(), "")
	now := time.Now()
	db.Create(&models.TwoFactor{UserID: user, Secret: "s", EnabledAt: &now})
	check(strict, "")
}
