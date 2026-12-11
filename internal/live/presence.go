package live

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// KindPresence tells teammates' apps that someone's presence changed; they fetch it again.
const KindPresence = "presence"

// HostRef names a shared host by its vault and item id. Names never reach the server.
type HostRef struct {
	VaultID uuid.UUID `json:"vault_id"`
	ItemID  string    `json:"item_id"`
}

type presenceDevice struct {
	streams int
	// lingering: in the grace period after the last stream closed; still counts as online.
	lingering bool
	visible   bool
	hosts     []HostRef
	// gen invalidates a pending expiry when a stream reopens or a new timer starts.
	gen int
}

// Presence is who is online and which shared hosts they report, per device, in memory only.
// A device counts once it has an open stream and has reported itself visible.
type Presence struct {
	mu    sync.Mutex
	users map[uuid.UUID]map[string]*presenceDevice
	// grace is how long a device stays online after its last stream closes. The stream ends
	// at every access-token expiry and the app reconnects within seconds.
	grace    time.Duration
	onChange func(user uuid.UUID)
}

func NewPresence() *Presence {
	return &Presence{users: map[uuid.UUID]map[string]*presenceDevice{}, grace: 30 * time.Second}
}

// Configure sets the change hook, called outside the lock whenever a user's visible presence
// changes, and (when non-zero) the grace period.
func (p *Presence) Configure(onChange func(user uuid.UUID), grace time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onChange = onChange
	if grace > 0 {
		p.grace = grace
	}
}

func (p *Presence) device(user uuid.UUID, id string) *presenceDevice {
	devs := p.users[user]
	if devs == nil {
		devs = map[string]*presenceDevice{}
		p.users[user] = devs
	}
	d := devs[id]
	if d == nil {
		d = &presenceDevice{}
		devs[id] = d
	}
	return d
}

func (p *Presence) snapshotLocked(user uuid.UUID) (bool, []HostRef) {
	online := false
	var hosts []HostRef
	for _, d := range p.users[user] {
		if !d.visible || (d.streams == 0 && !d.lingering) {
			continue
		}
		online = true
		for _, h := range d.hosts {
			if !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	slices.SortFunc(hosts, func(a, b HostRef) int {
		if c := strings.Compare(a.VaultID.String(), b.VaultID.String()); c != 0 {
			return c
		}
		return strings.Compare(a.ItemID, b.ItemID)
	})
	return online, hosts
}

// Snapshot returns whether the user is online and the de-duplicated hosts of their online devices.
func (p *Presence) Snapshot(user uuid.UUID) (online bool, hosts []HostRef) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotLocked(user)
}

// mutate runs fn under the lock and reports whether the user's snapshot changed. It never
// calls the hook, so the hub can call it while holding its own lock.
func (p *Presence) mutate(user uuid.UUID, fn func()) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	beforeOnline, beforeHosts := p.snapshotLocked(user)
	fn()
	afterOnline, afterHosts := p.snapshotLocked(user)
	return beforeOnline != afterOnline || !slices.Equal(beforeHosts, afterHosts)
}

// notify calls the change hook; never with a lock held, since the hook publishes to the hub.
func (p *Presence) notify(user uuid.UUID) {
	p.mu.Lock()
	hook := p.onChange
	p.mu.Unlock()
	if hook != nil {
		hook(user)
	}
}

func (p *Presence) change(user uuid.UUID, fn func()) {
	if p.mutate(user, fn) {
		p.notify(user)
	}
}

// expireLater forgets the device after the grace period unless something resets d.gen.
func (p *Presence) expireLaterLocked(user uuid.UUID, id string, d *presenceDevice) {
	d.gen++
	gen := d.gen
	time.AfterFunc(p.grace, func() {
		p.change(user, func() {
			if cur := p.users[user][id]; cur == d && d.gen == gen && d.streams == 0 {
				delete(p.users[user], id)
				if len(p.users[user]) == 0 {
					delete(p.users, user)
				}
			}
		})
	})
}

// Report replaces the device's visibility and hosts. Hidden devices keep no hosts.
func (p *Presence) Report(user uuid.UUID, device string, visible bool, hosts []HostRef) {
	if !visible {
		hosts = nil
	}
	p.change(user, func() {
		d := p.device(user, device)
		d.visible, d.hosts = visible, hosts
		// No stream yet (or any more): forget the report unless one opens.
		if d.streams == 0 && !d.lingering {
			p.expireLaterLocked(user, device, d)
		}
	})
}

// streamOpened and streamClosed are called under the hub's lock, so counts follow the hub's
// own list exactly; the caller notifies after releasing it.
func (p *Presence) streamOpened(user uuid.UUID, device string) bool {
	return p.mutate(user, func() {
		d := p.device(user, device)
		d.streams++
		d.lingering = false
		d.gen++
	})
}

func (p *Presence) streamClosed(user uuid.UUID, device string) bool {
	return p.mutate(user, func() {
		d := p.users[user][device]
		if d == nil || d.streams == 0 {
			return
		}
		d.streams--
		if d.streams == 0 {
			d.lingering = true
			p.expireLaterLocked(user, device, d)
		}
	})
}
