// Package audit writes a team's audit log. It sits apart from internal/teams so the sync
// push handler can record shared item changes without importing teams.
package audit

import (
	"errors"
	"time"

	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

const (
	TeamCreated       = "team_created"
	TeamRenamed       = "team_renamed"
	InviteSent        = "invite_sent"
	InviteRevoked     = "invite_revoked"
	InviteAccepted    = "invite_accepted"
	InviteDeclined    = "invite_declined"
	MemberRoleChanged = "member_role_changed"
	MemberRemoved     = "member_removed"
	MemberLeft        = "member_left"
	VaultCreated      = "vault_created"
	VaultRenamed      = "vault_renamed"
	VaultDeleted      = "vault_deleted"
	VaultKeyRotated   = "vault_key_rotated"
	ItemCreated       = "item_created"
	ItemUpdated       = "item_updated"
	ItemDeleted       = "item_deleted"
)

// ItemTables are the shared record tables whose changes are logged. History, preferences,
// workspaces and presets change constantly and would bury everything else.
var ItemTables = map[string]bool{
	"hosts": true, "groups": true, "keys": true, "identities": true, "snippets": true,
	"port_forwards": true, "proxies": true, "storage_accounts": true,
}

// coalesceWindow groups a burst of edits to one item by one person into a single entry.
const coalesceWindow = 10 * time.Minute

// Now is the clock Record stamps entries with; tests replace it.
var Now = time.Now

// Record writes e inside tx, the transaction of the change it describes.
func Record(tx *gorm.DB, e models.TeamAuditEvent) error {
	now := Now().UTC()
	if e.Action == ItemUpdated && e.ItemID != nil {
		var prior models.TeamAuditEvent
		err := tx.Where("team_id = ? AND actor_id = ? AND action = ? AND item_id = ? AND last_at >= ?",
			e.TeamID, e.ActorID, ItemUpdated, *e.ItemID, now.Add(-coalesceWindow)).
			Order("id DESC").Take(&prior).Error
		if err == nil {
			return tx.Model(&prior).Updates(map[string]any{"count": gorm.Expr("count + 1"), "last_at": now}).Error
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
	}
	e.ID, e.Count, e.CreatedAt, e.LastAt = 0, 1, now, now
	return tx.Create(&e).Error
}
