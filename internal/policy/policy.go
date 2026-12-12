// Package policy holds the team rules the server enforces.
package policy

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

// Why a member gets no vault data for a team.
const (
	TwoFactorRequired = "two_factor_required"
	IPNotAllowed      = "ip_not_allowed"
)

// Status answers a blocked request. Never 403: clients take a 403 on a vault as "access
// revoked" and mark the vault revoked for good, which a later unblock can't undo.
const Status = http.StatusLocked

// MaxAllowedIPs caps a team's address list.
const MaxAllowedIPs = 50

// CodeFor is the error code sent with Status for a reason.
func CodeFor(reason string) string {
	if reason == IPNotAllowed {
		return "IP_NOT_ALLOWED"
	}
	return "TWO_FACTOR_REQUIRED"
}

// MessageFor is the error message sent with Status for a reason.
func MessageFor(reason string) string {
	if reason == IPNotAllowed {
		return "this team only allows access from its listed addresses"
	}
	return "this team requires two-factor sign-in"
}

// HasTwoFactor reports whether the account has finished setting up two-factor sign-in.
func HasTwoFactor(db *gorm.DB, user uuid.UUID) (bool, error) {
	var n int64
	err := db.Model(&models.TwoFactor{}).Where("user_id = ? AND enabled_at IS NOT NULL", user).Count(&n).Error
	return n > 0, err
}

// Blocked returns why the user, asking from ip, may not have the team's vault data, or "" when they may.
func Blocked(db *gorm.DB, teamID, user uuid.UUID, ip string) (string, error) {
	var teams []models.Team
	if err := db.Select("require_two_factor", "allowed_ips").Where("id = ?", teamID).Limit(1).Find(&teams).Error; err != nil {
		return "", err
	}
	// A missing team is left to the membership checks.
	if len(teams) == 0 {
		return "", nil
	}
	has := false
	if teams[0].RequireTwoFactor {
		var err error
		if has, err = HasTwoFactor(db, user); err != nil {
			return "", err
		}
	}
	return BlockedBy(teams[0], has, ip), nil
}

// BlockedBy is Blocked for a team row already loaded, when the caller checked two-factor once.
func BlockedBy(team models.Team, hasTwoFactor bool, ip string) string {
	if team.RequireTwoFactor && !hasTwoFactor {
		return TwoFactorRequired
	}
	if !AllowedFrom(team.AllowedIPs, ip) {
		return IPNotAllowed
	}
	return ""
}

// AllowedFrom reports whether ip is inside the stored list. An empty list allows any address;
// an unknown address is outside every other list.
func AllowedFrom(list, ip string) bool {
	if list == "" {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, entry := range strings.Split(list, "\n") {
		if prefix, err := netip.ParsePrefix(entry); err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseAllowList checks and normalizes entries (single addresses or CIDR ranges): trimmed,
// masked, deduplicated, blanks dropped.
func ParseAllowList(entries []string) ([]string, error) {
	// Room for blanks and repeats, but no parsing of arbitrarily large requests.
	if len(entries) > 4*MaxAllowedIPs {
		return nil, fmt.Errorf("at most %d addresses or ranges", MaxAllowedIPs)
	}
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address or range", entry)
			}
			if p.Addr().Is4In6() {
				// ::ffff:10.0.0.0/104 is 10.0.0.0/8; clients are matched unmapped.
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address or range", entry)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.IsValid() {
			return nil, fmt.Errorf("%q is not an address or range", entry)
		}
		if key := prefix.String(); !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	if len(out) > MaxAllowedIPs {
		return nil, fmt.Errorf("at most %d addresses or ranges", MaxAllowedIPs)
	}
	return out, nil
}
