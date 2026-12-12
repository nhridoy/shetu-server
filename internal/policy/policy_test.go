package policy

import (
	"fmt"
	"strings"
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
	office := uuid.New()
	db.Create(&models.Team{ID: office, OwnerID: user, Name: "Office", AllowedIPs: "10.0.0.0/8"})
	check := func(team uuid.UUID, want string) {
		t.Helper()
		if got, err := Blocked(db, team, user, "198.51.100.1"); err != nil || got != want {
			t.Fatalf("team %s: %q %v, want %q", team, got, err, want)
		}
	}
	check(open, "")
	check(strict, TwoFactorRequired)
	// A team that no longer exists is not this rule's business.
	check(uuid.New(), "")
	check(office, IPNotAllowed)
	if got, _ := Blocked(db, office, user, "10.1.2.3"); got != "" {
		t.Fatalf("inside the list: %q", got)
	}
	now := time.Now()
	db.Create(&models.TwoFactor{UserID: user, Secret: "s", EnabledAt: &now})
	check(strict, "")
}

func TestParseAllowList(t *testing.T) {
	got, err := ParseAllowList([]string{"203.0.113.5", "10.0.0.0/8", " 2001:db8::/32 ", "10.1.2.3/8", ""})
	want := []string{"203.0.113.5/32", "10.0.0.0/8", "2001:db8::/32"}
	if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	if got, err := ParseAllowList([]string{"::ffff:10.0.0.0/104"}); err != nil || got[0] != "10.0.0.0/8" {
		t.Fatalf("mapped range: %v %v", got, err)
	}
	if _, err := ParseAllowList([]string{"nope"}); err == nil {
		t.Fatal("accepted a bad entry")
	}
	many := make([]string, MaxAllowedIPs+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.0.%d", i)
	}
	if _, err := ParseAllowList(many); err == nil {
		t.Fatal("accepted too many entries")
	}
	// Refused before parsing, even when the entries would collapse into one.
	same := make([]string, 4*MaxAllowedIPs+1)
	for i := range same {
		same[i] = "10.0.0.1"
	}
	if _, err := ParseAllowList(same); err == nil {
		t.Fatal("accepted an oversized request of duplicates")
	}
}

func TestAllowedFrom(t *testing.T) {
	list := "10.0.0.0/8\n203.0.113.5/32\n2001:db8::/32"
	for ip, want := range map[string]bool{
		"10.2.3.4":        true,
		"::ffff:10.2.3.4": true,
		"203.0.113.5":     true,
		"2001:db8::1":     true,
		"198.51.100.1":    false,
		"":                false,
		"not-an-ip":       false,
		"2001:db9::1":     false,
	} {
		if got := AllowedFrom(list, ip); got != want {
			t.Errorf("%q: got %v", ip, got)
		}
	}
	if !AllowedFrom("", "") {
		t.Fatal("an empty list must allow everyone")
	}
}

func TestBlockedBy(t *testing.T) {
	both := models.Team{RequireTwoFactor: true, AllowedIPs: "10.0.0.0/8"}
	if got := BlockedBy(both, false, "198.51.100.1"); got != TwoFactorRequired {
		t.Fatalf("two-factor first: %q", got)
	}
	if got := BlockedBy(both, true, "198.51.100.1"); got != IPNotAllowed {
		t.Fatalf("address: %q", got)
	}
	if got := BlockedBy(both, true, "10.9.9.9"); got != "" {
		t.Fatalf("allowed: %q", got)
	}
	if CodeFor(IPNotAllowed) != "IP_NOT_ALLOWED" || CodeFor(TwoFactorRequired) != "TWO_FACTOR_REQUIRED" {
		t.Fatal("codes")
	}
}

func TestParseForwardList(t *testing.T) {
	got, err := ParseForwardList([]string{" DB.internal:5432 ", "10.0.0.7:*", "*:443", "[2001:DB8::1]:22", "db.internal:5432", ""})
	want := []string{"db.internal:5432", "10.0.0.7:*", "*:443", "[2001:db8::1]:22"}
	if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	for _, bad := range []string{"db.internal", "db:0", "db:65536", "db:http", "2001:db8::1:22", "[nope]:22", "bad host:22", ":22", "*.example.com:22"} {
		if _, err := ParseForwardList([]string{bad}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	many := make([]string, MaxForwardRules+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.0.%d:22", i)
	}
	if _, err := ParseForwardList(many); err == nil {
		t.Fatal("accepted too many entries")
	}
	same := make([]string, 4*MaxForwardRules+1)
	for i := range same {
		same[i] = "db:22"
	}
	if _, err := ParseForwardList(same); err == nil {
		t.Fatal("accepted an oversized request of duplicates")
	}
}
