// Package policy holds the team rules the server enforces.
package policy

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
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

// MaxForwardRules caps a team's port-forward destination list.
const MaxForwardRules = 50

// ParseForwardList checks and normalizes port-forward destinations written as host:port, where
// host is a name, an address (IPv6 in brackets) or *, and port is 1-65535 or *. Entries are
// trimmed, lowercased, deduplicated, blanks dropped. Apps enforce the list; the server only stores it.
func ParseForwardList(entries []string) ([]string, error) {
	if len(entries) > 4*MaxForwardRules {
		return nil, fmt.Errorf("at most %d destinations", MaxForwardRules)
	}
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, raw := range entries {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		key, ok := forwardRule(entry)
		if !ok {
			return nil, fmt.Errorf("%q is not host:port", entry)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	if len(out) > MaxForwardRules {
		return nil, fmt.Errorf("at most %d destinations", MaxForwardRules)
	}
	return out, nil
}

func forwardRule(entry string) (string, bool) {
	cut := strings.LastIndex(entry, ":")
	if cut <= 0 {
		return "", false
	}
	host, port := entry[:cut], entry[cut+1:]
	if port != "*" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", false
		}
	}
	switch {
	case host == "*":
	case strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]"):
		addr, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", false
		}
		host = "[" + addr.String() + "]"
	default:
		if addr, err := netip.ParseAddr(host); err == nil {
			if !addr.Is4() {
				return "", false // a bare IPv6 address is ambiguous with the port
			}
			host = addr.String()
		} else if !validHostname(host) {
			return "", false
		}
	}
	return host + ":" + port, true
}

func validHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}
