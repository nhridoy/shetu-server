package purge

import (
	"context"
	"testing"
	"time"

	gormsqlite "github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var due = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

const goneEmail = "gone@example.com"

var allTables = []string{
	"users", "user_keys", "refresh_tokens", "auth_codes", "login_nonces", "vaults", "teams",
	"team_members", "team_invites", "team_sync_operations", "vault_key_envelopes", "vault_rotations",
	"groups", "hosts", "keys", "snippets", "identities", "storage_accounts", "proxies", "workspaces", "presets", "port_forwards", "session_history",
	"session_output_chunks", "session_preferences", "sync_changes", "sync_operations", "deleted_accounts",
}

var vaultTables = []string{
	"groups", "hosts", "keys", "snippets", "identities", "storage_accounts", "proxies", "workspaces", "presets", "port_forwards", "session_history",
	"session_output_chunks", "session_preferences", "sync_changes", "sync_operations",
	"vault_key_envelopes", "vault_rotations",
}

type seeded struct {
	user, otherMember, thirdOwner uuid.UUID
	personalVault, sharedVault    uuid.UUID
	ownedTeam, thirdTeam          uuid.UUID
	thirdVault                    uuid.UUID
}

func openDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(gormsqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// In-memory SQLite is per connection; the loop test reads from another goroutine.
	sqlDB.SetMaxOpenConns(1)
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	return db
}

func create(t *testing.T, db *gorm.DB, rows ...any) {
	t.Helper()
	for _, r := range rows {
		if err := db.Create(r).Error; err != nil {
			t.Fatalf("seed %T: %v", r, err)
		}
	}
}

// seedVaultRows puts one row in every vault-scoped table except envelopes.
func seedVaultRows(t *testing.T, db *gorm.DB, vaultID uuid.UUID) {
	t.Helper()
	sf := func() models.SessionSyncFields { return models.SessionSyncFields{ID: uuid.New(), VaultID: vaultID} }
	create(t, db,
		&models.Group{ID: uuid.New(), VaultID: vaultID},
		&models.Host{ID: uuid.New(), VaultID: vaultID},
		&models.Key{ID: uuid.New(), VaultID: vaultID},
		&models.Snippet{ID: uuid.New(), VaultID: vaultID},
		&models.Identity{ID: uuid.New(), VaultID: vaultID},
		&models.StorageAccount{ID: uuid.New(), VaultID: vaultID},
		&models.Proxy{ID: uuid.New(), VaultID: vaultID},
		&models.Workspace{ID: uuid.New(), VaultID: vaultID},
		&models.Preset{ID: uuid.New(), VaultID: vaultID},
		&models.PortForward{ID: uuid.New(), VaultID: vaultID},
		&models.SessionHistory{SessionSyncFields: sf()},
		&models.SessionOutputChunk{SessionSyncFields: sf()},
		&models.SessionPreferences{SessionSyncFields: sf()},
		&models.SyncChange{VaultID: vaultID, TableName: "hosts", RecordID: uuid.New(), Envelope: "{}"},
		&models.SyncOperation{DeviceID: uuid.New(), OperationID: uuid.New(), VaultID: vaultID, Outcome: "{}"},
		&models.VaultRotation{ID: uuid.New(), VaultID: vaultID, OperationID: uuid.New(), State: "staged"},
	)
}

func envelope(vaultID, teamID, recipient uuid.UUID) *models.VaultKeyEnvelope {
	return &models.VaultKeyEnvelope{ID: uuid.New(), VaultID: vaultID, TeamID: teamID, Epoch: 1, RecipientUserID: recipient}
}

// seedRichUser builds a user scheduled for deletion at `at` who has a personal
// vault, owns a team with another member and a shared vault, and is a member of
// a third party's team.
func seedRichUser(t *testing.T, db *gorm.DB, at time.Time) seeded {
	t.Helper()
	s := seeded{
		user: uuid.New(), otherMember: uuid.New(), thirdOwner: uuid.New(),
		personalVault: uuid.New(), sharedVault: uuid.New(), thirdVault: uuid.New(),
		ownedTeam: uuid.New(), thirdTeam: uuid.New(),
	}
	create(t, db,
		&models.User{ID: s.user, Email: goneEmail, FullName: "Gone", DeletionScheduledFor: &at},
		&models.User{ID: s.otherMember, Email: "other@example.com", FullName: "Other"},
		&models.User{ID: s.thirdOwner, Email: "third@example.com", FullName: "Third"},

		// Personal vault.
		&models.Vault{ID: s.personalVault, OwnerID: s.user, Kind: "personal", Name: "mine", IsDefault: true},

		// Owned team: the user, another member, a shared vault, a pending invite.
		&models.Team{ID: s.ownedTeam, OwnerID: s.user, Name: "owned"},
		&models.TeamMember{ID: uuid.New(), TeamID: s.ownedTeam, UserID: s.user, Role: "owner", State: "active"},
		&models.TeamMember{ID: uuid.New(), TeamID: s.ownedTeam, UserID: s.otherMember, Role: "member", State: "active"},
		&models.Vault{ID: s.sharedVault, OwnerID: s.user, TeamID: &s.ownedTeam, Kind: "team", Name: "shared", RotationState: "ready"},
		envelope(s.sharedVault, s.ownedTeam, s.user),
		envelope(s.sharedVault, s.ownedTeam, s.otherMember),
		&models.TeamInvite{ID: uuid.New(), TeamID: s.ownedTeam, RecipientUserID: uuid.New(), RecipientEmail: "invitee@example.com", Role: "member", State: "pending", InviterUserID: s.user},
		&models.TeamSyncOperation{UserID: s.user, OperationID: uuid.New(), Outcome: "{}"},
		&models.TeamAuditEvent{TeamID: s.ownedTeam, ActorID: s.user, Action: "team_created"},
		&models.TeamAuditEvent{TeamID: s.thirdTeam, ActorID: s.user, Action: "invite_accepted"},

		// Third party's team the user belongs to.
		&models.Team{ID: s.thirdTeam, OwnerID: s.thirdOwner, Name: "third"},
		&models.TeamMember{ID: uuid.New(), TeamID: s.thirdTeam, UserID: s.thirdOwner, Role: "owner", State: "active"},
		&models.TeamMember{ID: uuid.New(), TeamID: s.thirdTeam, UserID: s.user, Role: "member", State: "active"},
		&models.Vault{ID: s.thirdVault, OwnerID: s.thirdOwner, TeamID: &s.thirdTeam, Kind: "team", Name: "theirs", RotationState: "ready"},
		envelope(s.thirdVault, s.thirdTeam, s.user),
		envelope(s.thirdVault, s.thirdTeam, s.thirdOwner),
		&models.TeamInvite{ID: uuid.New(), TeamID: s.thirdTeam, RecipientUserID: s.user, RecipientEmail: goneEmail, Role: "admin", State: "pending", InviterUserID: s.thirdOwner},

		// Credentials.
		&models.RefreshToken{UserID: s.user, TokenHash: "rt", DeviceID: "d", ExpiresAt: at.Add(time.Hour)},
		&models.Device{UserID: s.user, DeviceID: "11111111-1111-1111-1111-111111111111", Name: "Alice's MacBook", LastSeenAt: at},
		&models.UserKey{UserID: s.user, KeyType: "identity", Payload: "p"},
		&models.AuthCode{CodeHash: "ac", Purpose: "verify", UserID: s.user, DeviceID: "d", ExpiresAt: at.Add(time.Hour)},
		&models.TwoFactor{UserID: s.user, Secret: "sealed"},
		&models.TwoFactorBackupCode{UserID: s.user, CodeHash: "bc"},
		&models.TwoFactorChallenge{UserID: s.user, TokenHash: "ch", Path: "login", ExpiresAt: at.Add(time.Hour)},
		&models.SecurityEvent{UserID: s.user, Kind: "sign_in", IP: "203.0.113.7"},
		&models.LoginNonce{Email: goneEmail, NonceHash: "n1", ExpiresAt: at.Add(time.Hour)},
		&models.LoginNonce{Email: "third@example.com", NonceHash: "n2", ExpiresAt: at.Add(time.Hour)},
	)
	seedVaultRows(t, db, s.personalVault)
	seedVaultRows(t, db, s.sharedVault)
	seedVaultRows(t, db, s.thirdVault)
	return s
}

type check struct {
	table, where string
	args         []any
}

func count(t *testing.T, db *gorm.DB, table, where string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := db.Table(table).Where(where, args...).Count(&n).Error; err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func tableCounts(t *testing.T, db *gorm.DB) map[string]int64 {
	t.Helper()
	counts := map[string]int64{}
	for _, table := range allTables {
		counts[table] = count(t, db, table, "1 = 1")
	}
	return counts
}

func TestPurgeRemovesEverything(t *testing.T) {
	db := openDB(t)
	s := seedRichUser(t, db, due)

	n, err := PurgeDue(db, due.Add(time.Second))
	if err != nil || n != 1 {
		t.Fatalf("PurgeDue = %d, %v; want 1, nil", n, err)
	}

	gone := []uuid.UUID{s.personalVault, s.sharedVault}
	checks := []check{
		{"users", "id = ?", []any{s.user}},
		{"user_keys", "user_id = ?", []any{s.user}},
		{"refresh_tokens", "user_id = ?", []any{s.user}},
		{"devices", "user_id = ?", []any{s.user}},
		{"auth_codes", "user_id = ?", []any{s.user}},
		{"two_factors", "user_id = ?", []any{s.user}},
		{"two_factor_backup_codes", "user_id = ?", []any{s.user}},
		{"two_factor_challenges", "user_id = ?", []any{s.user}},
		{"security_events", "user_id = ?", []any{s.user}},
		{"login_nonces", "email = ?", []any{goneEmail}},
		{"team_sync_operations", "user_id = ?", []any{s.user}},
		{"vaults", "owner_id = ? OR id IN ? OR team_id = ?", []any{s.user, gone, s.ownedTeam}},
		{"teams", "owner_id = ? OR id = ?", []any{s.user, s.ownedTeam}},
		{"team_members", "user_id = ? OR team_id = ?", []any{s.user, s.ownedTeam}},
		{"team_invites", "team_id = ? OR recipient_user_id = ? OR inviter_user_id = ? OR recipient_email = ?", []any{s.ownedTeam, s.user, s.user, goneEmail}},
		{"vault_key_envelopes", "recipient_user_id = ? OR team_id = ? OR vault_id IN ?", []any{s.user, s.ownedTeam, gone}},
		{"team_audit_events", "team_id = ?", []any{s.ownedTeam}},
	}
	for _, table := range vaultTables {
		checks = append(checks, check{table, "vault_id IN ?", []any{gone}})
	}
	for _, c := range checks {
		if n := count(t, db, c.table, c.where, c.args...); n != 0 {
			t.Errorf("%s: %d rows still reference the purged user", c.table, n)
		}
	}

	var tomb models.DeletedAccount
	if err := db.Where("user_id = ?", s.user).Take(&tomb).Error; err != nil {
		t.Fatalf("deleted_accounts row: %v", err)
	}
	if !tomb.DeletedAt.Equal(due.Add(time.Second)) {
		t.Errorf("deleted_at = %v", tomb.DeletedAt)
	}

	// Other people keep their accounts, the third party keeps its team.
	for _, id := range []uuid.UUID{s.otherMember, s.thirdOwner} {
		if count(t, db, "users", "id = ?", id) != 1 {
			t.Errorf("user %s was deleted", id)
		}
	}
	if count(t, db, "teams", "id = ?", s.thirdTeam) != 1 {
		t.Error("third-party team was deleted")
	}
	// The third party's history keeps what the purged user did there.
	if count(t, db, "team_audit_events", "team_id = ? AND actor_id = ?", s.thirdTeam, s.user) != 1 {
		t.Error("third-party team audit entry was deleted")
	}
	if count(t, db, "team_members", "team_id = ? AND user_id = ? AND state = ?", s.thirdTeam, s.thirdOwner, "active") != 1 {
		t.Error("third-party team owner membership was touched")
	}
	if count(t, db, "vault_key_envelopes", "vault_id = ? AND recipient_user_id = ?", s.thirdVault, s.thirdOwner) != 1 {
		t.Error("third-party owner's envelope was deleted")
	}
	if count(t, db, "login_nonces", "email = ?", "third@example.com") != 1 {
		t.Error("someone else's login nonce was deleted")
	}
	for _, table := range vaultTables {
		if table == "vault_key_envelopes" {
			continue
		}
		if count(t, db, table, "vault_id = ?", s.thirdVault) != 1 {
			t.Errorf("%s: third-party vault row was deleted", table)
		}
	}
	var v models.Vault
	if err := db.Where("id = ?", s.thirdVault).Take(&v).Error; err != nil {
		t.Fatalf("third-party vault: %v", err)
	}
	if v.RotationState != "rotation_required" {
		t.Errorf("third-party vault rotation_state = %q, want rotation_required", v.RotationState)
	}
}

func TestPurgeSkipsUsersNotDue(t *testing.T) {
	db := openDB(t)
	seedRichUser(t, db, due)
	before := tableCounts(t, db)

	n, err := PurgeDue(db, due.Add(-time.Second))
	if err != nil || n != 0 {
		t.Fatalf("PurgeDue = %d, %v; want 0, nil", n, err)
	}
	after := tableCounts(t, db)
	for table, c := range before {
		if after[table] != c {
			t.Errorf("%s: %d rows before, %d after", table, c, after[table])
		}
	}
}

func TestPurgeRollsBackOnError(t *testing.T) {
	db := openDB(t)
	s := seedRichUser(t, db, due)
	if err := db.Exec(`CREATE TRIGGER fail_user_delete BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'boom'); END;`).Error; err != nil {
		t.Fatal(err)
	}
	before := tableCounts(t, db)

	n, err := PurgeDue(db, due.Add(time.Second))
	if err == nil || n != 0 {
		t.Fatalf("PurgeDue = %d, %v; want 0 and an error", n, err)
	}
	after := tableCounts(t, db)
	for table, c := range before {
		if after[table] != c {
			t.Errorf("%s: %d rows before, %d after", table, c, after[table])
		}
	}
	var v models.Vault
	if err := db.Where("id = ?", s.thirdVault).Take(&v).Error; err != nil {
		t.Fatal(err)
	}
	if v.RotationState != "ready" {
		t.Errorf("third-party vault rotation not rolled back: %q", v.RotationState)
	}
	if count(t, db, "team_members", "team_id = ? AND user_id = ? AND state = ?", s.thirdTeam, s.user, "active") != 1 {
		t.Error("membership removal not rolled back")
	}
}

func TestPurgeIsIdempotent(t *testing.T) {
	db := openDB(t)
	seedRichUser(t, db, due)
	if n, err := PurgeDue(db, due); err != nil || n != 1 {
		t.Fatalf("first PurgeDue = %d, %v; want 1, nil", n, err)
	}
	if n, err := PurgeDue(db, due); err != nil || n != 0 {
		t.Fatalf("second PurgeDue = %d, %v; want 0, nil", n, err)
	}
}

func TestRunPurgeLoopRunsImmediately(t *testing.T) {
	db := openDB(t)
	// Due in the past so the loop's own time.Now() picks it up.
	s := seedRichUser(t, db, time.Now().Add(-time.Minute))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunPurgeLoop(ctx, db, time.Hour)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for count(t, db, "deleted_accounts", "user_id = ?", s.user) == 0 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("user not purged before the first tick")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunPurgeLoop did not return after cancel")
	}
}

func TestPurgeSkipsUserCancelledBeforeTransaction(t *testing.T) {
	db := openDB(t)
	s := seedRichUser(t, db, due)
	// Cancelled after PurgeDue picked the user but before purgeUser re-read it.
	if err := db.Model(&models.User{}).Where("id = ?", s.user).Update("deletion_scheduled_for", nil).Error; err != nil {
		t.Fatal(err)
	}
	before := tableCounts(t, db)

	var done bool
	err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		done, err = purgeUser(tx, s.user, due.Add(time.Second))
		return err
	})
	if err != nil || done {
		t.Fatalf("purgeUser = %v, %v; want false, nil", done, err)
	}
	after := tableCounts(t, db)
	for table, c := range before {
		if after[table] != c {
			t.Errorf("%s: %d rows before, %d after", table, c, after[table])
		}
	}
}

func TestPurgeOnlyDueUsersInMixedRun(t *testing.T) {
	db := openDB(t)
	s := seedRichUser(t, db, due)
	future := uuid.New()
	futureVault := uuid.New()
	later := due.Add(24 * time.Hour)
	create(t, db,
		&models.User{ID: future, Email: "later@example.com", FullName: "Later", DeletionScheduledFor: &later},
		&models.Vault{ID: futureVault, OwnerID: future, Kind: "personal", Name: "later", IsDefault: true},
	)
	seedVaultRows(t, db, futureVault)

	n, err := PurgeDue(db, due.Add(time.Second))
	if err != nil || n != 1 {
		t.Fatalf("PurgeDue = %d, %v; want 1, nil", n, err)
	}
	if count(t, db, "deleted_accounts", "user_id = ?", s.user) != 1 {
		t.Error("due user was not purged")
	}
	if count(t, db, "deleted_accounts", "user_id = ?", future) != 0 {
		t.Error("future user was purged")
	}
	if count(t, db, "users", "id = ? AND deletion_scheduled_for IS NOT NULL", future) != 1 {
		t.Error("future user row or date was touched")
	}
	if count(t, db, "users", "id = ?", s.otherMember) != 1 {
		t.Error("member of the purged user's team was deleted")
	}
	if count(t, db, "vaults", "id = ?", futureVault) != 1 {
		t.Error("future user's vault was deleted")
	}
	for _, table := range vaultTables {
		if table == "vault_key_envelopes" {
			continue
		}
		if count(t, db, table, "vault_id = ?", futureVault) != 1 {
			t.Errorf("%s: future user's vault row was deleted", table)
		}
	}
}

// Postgres serialises the purge against a concurrent Cancel or push only if
// these reads take row locks; SQLite drops the clause, so inspect the statement.
func TestPurgeLocksUserAndVaultRows(t *testing.T) {
	db := openDB(t)
	seedRichUser(t, db, due)
	locked := map[string]int{}
	if err := db.Callback().Query().Before("gorm:query").Register("test:record_locks", func(d *gorm.DB) {
		if _, ok := d.Statement.Clauses["FOR"]; ok {
			locked[d.Statement.Table]++
		}
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := PurgeDue(db, due.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("PurgeDue = %d, %v; want 1, nil", n, err)
	}
	if locked["users"] != 1 {
		t.Errorf("user re-check locked %d times, want 1", locked["users"])
	}
	if locked["teams"] != 1 {
		t.Errorf("owned-team read locked %d times, want 1", locked["teams"])
	}
	if locked["vaults"] != 2 {
		t.Errorf("vault id reads locked %d times, want 2 (owned-team and personal)", locked["vaults"])
	}
}

func TestPurgeOldSecurityEvents(t *testing.T) {
	db := openDB(t)
	uid := uuid.New()
	if err := db.Create(&models.User{ID: uid, Email: "old-events@example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	db.Create(&models.SecurityEvent{UserID: uid, Kind: "sign_in", CreatedAt: now.Add(-91 * 24 * time.Hour)})
	db.Create(&models.SecurityEvent{UserID: uid, Kind: "sign_in", CreatedAt: now.Add(-89 * 24 * time.Hour)})
	n, err := PurgeOldSecurityEvents(db, now)
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want 1", n, err)
	}
	var left int64
	db.Model(&models.SecurityEvent{}).Where("user_id = ?", uid).Count(&left)
	if left != 1 {
		t.Fatalf("left %d, want 1", left)
	}
}

func TestPurgeOldTeamAuditEvents(t *testing.T) {
	db := openDB(t)
	team := uuid.New()
	now := time.Now().UTC()
	event := func(created, last time.Time) uint {
		e := models.TeamAuditEvent{TeamID: team, ActorID: uuid.New(), Action: "item_updated", CreatedAt: created, LastAt: last}
		if err := db.Create(&e).Error; err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	expired := event(now.Add(-366*24*time.Hour), now.Add(-366*24*time.Hour))
	recent := event(now.Add(-10*24*time.Hour), now.Add(-10*24*time.Hour))
	// A merged edit streak that started long ago but is still going.
	streak := event(now.Add(-400*24*time.Hour), now.Add(-24*time.Hour))
	// Just inside the window, purged with a clock in a non-UTC zone.
	edge := event(now.Add(-365*24*time.Hour+30*time.Minute), now.Add(-365*24*time.Hour+30*time.Minute))
	n, err := PurgeOldTeamAuditEvents(db, now.In(time.FixedZone("IST", 5*3600+1800)))
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want 1", n, err)
	}
	var left []uint
	db.Model(&models.TeamAuditEvent{}).Where("team_id = ?", team).Order("id").Pluck("id", &left)
	if len(left) != 3 || left[0] != recent || left[1] != streak || left[2] != edge {
		t.Fatalf("left %v; want recent %d, streak %d, edge %d (expired %d gone)", left, recent, streak, edge, expired)
	}
}
