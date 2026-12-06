package models

import (
	"time"

	"github.com/google/uuid"
)

// TeamAuditEvent is one entry in a team's audit log. It holds ids only: vault contents are
// end-to-end encrypted, so clients turn vault and item ids into names themselves.
type TeamAuditEvent struct {
	ID            uint       `gorm:"primaryKey;autoIncrement;index:idx_team_audit_team_id,priority:2"`
	TeamID        uuid.UUID  `gorm:"type:uuid;not null;index:idx_team_audit_team_id,priority:1;index:idx_team_audit_item,priority:1"`
	ActorID       uuid.UUID  `gorm:"type:uuid;not null"`
	Action        string     `gorm:"not null"`
	SubjectUserID *uuid.UUID `gorm:"type:uuid"`
	VaultID       *uuid.UUID `gorm:"type:uuid"`
	ItemTable     string     `gorm:"not null;default:''"`
	ItemID        *uuid.UUID `gorm:"type:uuid;index:idx_team_audit_item,priority:2"`
	// A team name or a role; never decrypted content.
	Detail    string    `gorm:"not null;default:''"`
	Count     int       `gorm:"not null;default:1"`
	CreatedAt time.Time `gorm:"index"`
	LastAt    time.Time
}

func (TeamAuditEvent) TableName() string { return "team_audit_events" }
