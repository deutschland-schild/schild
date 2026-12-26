package internal

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal/access_page"
	"github.com/deutschland-schild/schild/gateway/feature/metrics"
)

// AccessLockState holds the protections in force, and the wrong passwords it has counted. It
// outlives a reload of the config: a lock set through the service of one config is in force
// for both, and a reload gives nobody new attempts.
type AccessLockState struct {
	// dependencies

	// Called after an attempt to log in, for events and metrics. Each may be nil.
	onLogin       func(website string, prefix netip.Prefix, now time.Time)
	onLockout     func(website string, prefix netip.Prefix, until time.Time)
	OnLoginResult func(result string) // LoginResult..., set by useMetrics

	// instantiated
	wrongPasswords *wrongPasswordLimiter
	hashSlots      chan struct{}
	hashWait       time.Duration // for a free hash slot

	// state
	usesMetrics sync.Once
	current     atomic.Pointer[PersistentAccessLockState]
	changeLock  sync.Mutex // around changes of current and of schild.db
	loaded      bool       // AccessLockService.Load has read schild.db
}

// A hash takes much memory by design (FEAT-09).
const (
	maxHashesAtOnce = 2
	defaultHashWait = 2 * time.Second
)

// NewAccessLockState has no protections until AccessLockService.Load. A gateway without any
// has one as well: it costs one map lookup per request.
func NewAccessLockState() *AccessLockState {
	state := &AccessLockState{wrongPasswords: newWrongPasswordLimiter(), hashSlots: make(chan struct{}, maxHashesAtOnce), hashWait: defaultHashWait}
	state.current.Store(&PersistentAccessLockState{Entries: map[string]*access_page.StoredAccessProtection{}})
	return state
}

// useMetrics is called by every config. The metrics are the same in each, and logins
// already use them after the first.
func (s *AccessLockState) useMetrics(m *metrics.Metrics) {
	s.usesMetrics.Do(func() {
		s.OnLoginResult = func(result string) { m.AccessLogins.WithLabelValues(result).Inc() }
	})
}

// PutInForce does not write to schild.db. The next request is decided by s.
func (l *AccessLockState) PutInForce(s *PersistentAccessLockState) { l.current.Store(s) }

// Current returns the copy in force. Do not change it.
func (l *AccessLockState) Current() *PersistentAccessLockState { return l.current.Load() }

// Lookup returns the access lock of website, nil without one.
func (l *AccessLockState) Lookup(website string) *access_page.StoredAccessProtection {
	if l == nil {
		return nil
	}
	s := l.current.Load()
	if len(s.Entries) == 0 {
		return nil
	}
	return s.Entries[website]
}

// MaintenanceOf returns the maintenance mode of website, nil when it is off.
func (l *AccessLockState) MaintenanceOf(website string) *StoredMaintenance {
	if l == nil {
		return nil
	}
	return l.current.Load().Maintenance[website]
}

// SessionKey signs the session cookies of this gateway.
func (l *AccessLockState) SessionKey() []byte { return l.current.Load().Key }

func (l *AccessLockState) loggedIn(website string, prefix netip.Prefix, at time.Time) {
	if l.onLogin != nil {
		l.onLogin(website, prefix, at)
	}
}

func (l *AccessLockState) lockedOut(website string, prefix netip.Prefix, until time.Time) {
	if l.onLockout != nil {
		l.onLockout(website, prefix, until)
	}
}

func (l *AccessLockState) countLogin(result string) {
	if l.OnLoginResult != nil {
		l.OnLoginResult(result)
	}
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AccessLockState) Destruct() error { return nil }

var _ accesslock.CalledFromHotPath = (*AccessLockState)(nil)
