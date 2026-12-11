// Package policy holds the team rules the server enforces.
package policy

import (
	"net/http"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

// TwoFactorRequired is why a member of a team that requires two-factor gets no vault data.
const TwoFactorRequired = "two_factor_required"

// Status answers a blocked request. Never 403: clients take a 403 on a vault as "access
// revoked" and mark the vault revoked for good, which a later unblock can't undo.
const Status = http.StatusLocked

// Code is the error code sent with Status.
const Code = "TWO_FACTOR_REQUIRED"

// HasTwoFactor reports whether the account has finished setting up two-factor sign-in.
func HasTwoFactor(db *gorm.DB, user uuid.UUID) (bool, error) {
	var n int64
	err := db.Model(&models.TwoFactor{}).Where("user_id = ? AND enabled_at IS NOT NULL", user).Count(&n).Error
	return n > 0, err
}

// Blocked returns why the user may not have the team's vault data, or "" when they may.
func Blocked(db *gorm.DB, teamID, user uuid.UUID) (string, error) {
	var teams []models.Team
	if err := db.Select("require_two_factor").Where("id = ?", teamID).Limit(1).Find(&teams).Error; err != nil {
		return "", err
	}
	// A missing team is left to the membership checks.
	if len(teams) == 0 || !teams[0].RequireTwoFactor {
		return "", nil
	}
	has, err := HasTwoFactor(db, user)
	if err != nil {
		return "", err
	}
	return BlockedBy(teams[0], has), nil
}

// BlockedBy is Blocked for a team row already loaded, when the caller checked two-factor once.
func BlockedBy(team models.Team, hasTwoFactor bool) string {
	if team.RequireTwoFactor && !hasTwoFactor {
		return TwoFactorRequired
	}
	return ""
}
