package sync

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nhridoy/shetu-server/internal/models"
)

func TestPolicyBlocksPullAndPush(t *testing.T) {
	s := newAuditServer(t, true)
	push := func() int {
		body := hostPush(s.vaultID, s.device)
		record := body["operations"].([]any)[0].(map[string]any)["record"].(map[string]any)
		record["data"] = teamCiphertext("hosts", s.vaultID, 1)
		return syncRequest(t, s.router, s.cfg, s.owner, s.device, "/api/v1/sync/push", body).Code
	}
	pullBody := ""
	pull := func() int {
		w := syncRequest(t, s.router, s.cfg, s.owner, s.device, "/api/v1/sync/pull",
			map[string]any{"vault_id": s.vaultID.String(), "after_cursor": 0, "limit": 10})
		pullBody = w.Body.String()
		return w.Code
	}
	if p, q := push(), pull(); p != http.StatusOK || q != http.StatusOK {
		t.Fatalf("before the policy: push %d pull %d", p, q)
	}
	s.db.Model(&models.Team{}).Where("id = ?", s.team).Update("require_two_factor", true)
	// Not 403: clients take a 403 as "access revoked" and mark the vault revoked for good.
	if p, q := push(), pull(); p != http.StatusLocked || q != http.StatusLocked {
		t.Fatalf("blocked: push %d pull %d", p, q)
	}
	if !strings.Contains(pullBody, `"code":"TWO_FACTOR_REQUIRED"`) {
		t.Fatalf("pull body: %s", pullBody)
	}
	// A two-factor set-up that was never confirmed doesn't count.
	s.db.Create(&models.TwoFactor{UserID: s.owner, PendingSecret: "s"})
	if p, q := push(), pull(); p != http.StatusLocked || q != http.StatusLocked {
		t.Fatalf("unconfirmed two-factor: push %d pull %d", p, q)
	}
	now := time.Now()
	s.db.Model(&models.TwoFactor{}).Where("user_id = ?", s.owner).Update("enabled_at", &now)
	if p, q := push(), pull(); p != http.StatusOK || q != http.StatusOK {
		t.Fatalf("with two-factor: push %d pull %d", p, q)
	}
}

func TestIPPolicyBlocksPullAndPush(t *testing.T) {
	s := newAuditServer(t, true)
	pushBody, pullBody := "", ""
	push := func() int {
		body := hostPush(s.vaultID, s.device)
		record := body["operations"].([]any)[0].(map[string]any)["record"].(map[string]any)
		record["data"] = teamCiphertext("hosts", s.vaultID, 1)
		w := syncRequest(t, s.router, s.cfg, s.owner, s.device, "/api/v1/sync/push", body)
		pushBody = w.Body.String()
		return w.Code
	}
	pull := func() int {
		w := syncRequest(t, s.router, s.cfg, s.owner, s.device, "/api/v1/sync/pull",
			map[string]any{"vault_id": s.vaultID.String(), "after_cursor": 0, "limit": 10})
		pullBody = w.Body.String()
		return w.Code
	}
	// Test requests come from 192.0.2.1.
	s.db.Model(&models.Team{}).Where("id = ?", s.team).Update("allowed_ips", "10.0.0.0/8")
	if p, q := push(), pull(); p != http.StatusLocked || q != http.StatusLocked {
		t.Fatalf("outside the list: push %d pull %d", p, q)
	}
	for _, body := range []string{pushBody, pullBody} {
		if !strings.Contains(body, `"code":"IP_NOT_ALLOWED"`) {
			t.Fatalf("body: %s", body)
		}
	}
	s.db.Model(&models.Team{}).Where("id = ?", s.team).Update("allowed_ips", "10.0.0.0/8\n192.0.2.0/24")
	if p, q := push(), pull(); p != http.StatusOK || q != http.StatusOK {
		t.Fatalf("inside the list: push %d pull %d", p, q)
	}
}
