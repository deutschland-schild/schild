package impl

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

// AccessLockState holds the protections in force, and the stage of the hot path with the
// wrong passwords it has counted. It outlives a reload of the config: a lock set through
// the service of one config is in force for both.
type AccessLockState struct {
	// dependencies

	// Called after an attempt to log in, for events and metrics. Each may be nil.
	onLogin       func(website string, prefix netip.Prefix, now time.Time)
	onLockout     func(website string, prefix netip.Prefix, until time.Time)
	OnLoginResult func(result string) // for_hot_path.LoginResult..., set by useMetrics

	// instantiated
	stage hot_path.AccessLockStage

	// state
	usesMetrics sync.Once
	current     atomic.Pointer[PersistentAccessLockState]
	changeLock  sync.Mutex // around changes of current and of schild.db
	loaded      bool       // AccessLockService.Load has read schild.db
}

// NewAccessLockState has no protections until AccessLockService.Load. A gateway without any
// has one as well: it costs one map lookup per request.
func NewAccessLockState() *AccessLockState {
	state := &AccessLockState{}
	state.stage = for_hot_path.NewAccessLockStage(state)
	state.current.Store(&PersistentAccessLockState{Entries: map[string]*accesslock.StoredAccessProtection{}})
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

func (l *AccessLockState) Lookup(website string) *accesslock.StoredAccessProtection {
	if l == nil {
		return nil
	}
	s := l.current.Load()
	if len(s.Entries) == 0 {
		return nil
	}
	return s.Entries[website]
}

func (l *AccessLockState) MaintenanceOf(website string) *accesslock.StoredMaintenance {
	if l == nil {
		return nil
	}
	return l.current.Load().Maintenance[website]
}

// SessionKey signs the session cookies of this gateway.
func (l *AccessLockState) SessionKey() []byte { return l.current.Load().Key }

func (l *AccessLockState) LoggedIn(website string, prefix netip.Prefix, at time.Time) {
	if l.onLogin != nil {
		l.onLogin(website, prefix, at)
	}
}

func (l *AccessLockState) LockedOut(website string, prefix netip.Prefix, until time.Time) {
	if l.onLockout != nil {
		l.onLockout(website, prefix, until)
	}
}

func (l *AccessLockState) CountLogin(result string) {
	if l.OnLoginResult != nil {
		l.OnLoginResult(result)
	}
}

// AccessLockStage is the same one for every config.
func (l *AccessLockState) AccessLockStage() hot_path.AccessLockStage { return l.stage }

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AccessLockState) Destruct() error { return nil }

var (
	_ accesslock.CalledFromHotPath     = (*AccessLockState)(nil)
	_ hot_path.ProvidesAccessLockStage = (*AccessLockState)(nil)
)
