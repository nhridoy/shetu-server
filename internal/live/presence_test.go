package live

import (
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

const testGrace = 20 * time.Millisecond

// watchChanges returns a hub with a short grace period and a reader of its change calls.
func watchChanges(t *testing.T) (*Hub, func() []uuid.UUID) {
	t.Helper()
	var mu sync.Mutex
	var got []uuid.UUID
	h := NewHub()
	h.Presence.Configure(func(u uuid.UUID) {
		mu.Lock()
		got = append(got, u)
		mu.Unlock()
	}, testGrace)
	return h, func() []uuid.UUID {
		mu.Lock()
		defer mu.Unlock()
		return append([]uuid.UUID(nil), got...)
	}
}

func afterGrace() { time.Sleep(4 * testGrace) }

func host(item string) HostRef {
	return HostRef{VaultID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), ItemID: item}
}

func TestPresenceNeedsStreamAndVisibleReport(t *testing.T) {
	h, _ := watchChanges(t)
	u := uuid.New()

	_, cancel := h.Subscribe(u, "d1")
	defer cancel()
	if online, _ := h.Presence.Snapshot(u); online {
		t.Fatal("a device that hasn't reported must not count as online")
	}

	h.Presence.Report(u, "d1", true, []HostRef{host("web")})
	online, hosts := h.Presence.Snapshot(u)
	if !online || len(hosts) != 1 || hosts[0].ItemID != "web" {
		t.Fatalf("got online=%v hosts=%v", online, hosts)
	}

	h.Presence.Report(u, "d1", false, []HostRef{host("web")})
	if online, hosts := h.Presence.Snapshot(u); online || len(hosts) != 0 {
		t.Fatalf("hidden device: got online=%v hosts=%v", online, hosts)
	}
}

func TestPresenceReportWithoutStreamIsOffline(t *testing.T) {
	h, _ := watchChanges(t)
	u := uuid.New()
	h.Presence.Report(u, "d1", true, []HostRef{host("web")})
	if online, _ := h.Presence.Snapshot(u); online {
		t.Fatal("no open stream: offline")
	}
}

func TestPresenceGoesOfflineAfterGrace(t *testing.T) {
	h, changes := watchChanges(t)
	u := uuid.New()
	_, cancel := h.Subscribe(u, "d1")
	h.Presence.Report(u, "d1", true, nil)
	if n := len(changes()); n != 1 {
		t.Fatalf("coming online: %d changes, want 1", n)
	}

	cancel()
	if online, _ := h.Presence.Snapshot(u); !online {
		t.Fatal("still online inside the grace period")
	}
	afterGrace()
	if online, _ := h.Presence.Snapshot(u); online {
		t.Fatal("offline once the grace period ends")
	}
	if n := len(changes()); n != 2 {
		t.Fatalf("going offline: %d changes total, want 2", n)
	}
}

func TestPresenceReconnectInsideGraceIsSilent(t *testing.T) {
	h, changes := watchChanges(t)
	u := uuid.New()
	_, cancel := h.Subscribe(u, "d1")
	h.Presence.Report(u, "d1", true, []HostRef{host("web")})
	cancel()
	_, cancel2 := h.Subscribe(u, "d1")
	defer cancel2()
	afterGrace()

	online, hosts := h.Presence.Snapshot(u)
	if !online || len(hosts) != 1 {
		t.Fatalf("got online=%v hosts=%v", online, hosts)
	}
	if n := len(changes()); n != 1 {
		t.Fatalf("token-refresh reconnect: %d changes, want only the first", n)
	}
}

func TestPresenceTwoDevices(t *testing.T) {
	h, _ := watchChanges(t)
	u := uuid.New()
	_, c1 := h.Subscribe(u, "d1")
	_, c2 := h.Subscribe(u, "d2")
	defer c2()
	h.Presence.Report(u, "d1", true, []HostRef{host("web")})
	h.Presence.Report(u, "d2", true, []HostRef{host("db"), host("web")})

	_, hosts := h.Presence.Snapshot(u)
	if len(hosts) != 2 {
		t.Fatalf("hosts de-duplicated across devices: got %v", hosts)
	}

	c1()
	afterGrace()
	online, hosts := h.Presence.Snapshot(u)
	if !online || len(hosts) != 2 {
		t.Fatalf("the other device keeps the user online with its hosts: online=%v hosts=%v", online, hosts)
	}
}

func TestPresenceSameReportIsSilent(t *testing.T) {
	h, changes := watchChanges(t)
	u := uuid.New()
	_, cancel := h.Subscribe(u, "d1")
	defer cancel()
	h.Presence.Report(u, "d1", true, []HostRef{host("web")})
	h.Presence.Report(u, "d1", true, []HostRef{host("web")})
	if n := len(changes()); n != 1 {
		t.Fatalf("%d changes, want 1", n)
	}
	h.Presence.Report(u, "d1", true, []HostRef{host("db")})
	if n := len(changes()); n != 2 {
		t.Fatalf("a new host set is a change: %d changes, want 2", n)
	}
}

func TestPresenceEvictedStreamCounts(t *testing.T) {
	h, _ := watchChanges(t)
	u := uuid.New()
	var cancels []func()
	for i := 0; i < maxStreamsPerUser+1; i++ {
		_, c := h.Subscribe(u, "d1")
		cancels = append(cancels, c)
	}
	h.Presence.Report(u, "d1", true, nil)
	for _, c := range cancels {
		c()
	}
	afterGrace()
	if online, _ := h.Presence.Snapshot(u); online {
		t.Fatal("every stream closed (one by eviction): offline")
	}
}
