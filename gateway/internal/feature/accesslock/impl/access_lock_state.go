package impl

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
)

// AccessLockState holds the protections in force and the wrong passwords counted. It
// outlives a reload of the config: the service of the config before still answers
// requests, and a lock set through one is in force for both.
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

// AccessDecision says whether a request to a website passes, and why not.
type AccessDecision struct {
	access.Result
	Stored  *accesslock.StoredAccessProtection
	Website string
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

// Guard answers a request to a locked website (FEAT-09): the login form at
// LoginPath, or the maintenance, login or "Kein Zugriff" page. A request that
// passes loses the session cookie before the WAF and the app.
func (l *AccessLockState) Guard(r *http.Request, q modules.GuardRequest) *modules.GuardAnswer {
	// Maintenance mode first (FEAT-09): it closes the whole website, the login
	// form included, for everyone outside the own networks.
	if decision, stopped := l.decideMaintenance(r, q.Website, q.Client, q.Own); stopped {
		return answerWithPage(decision, q)
	}
	if r.URL.Path == LoginPath {
		// The login reads its small form itself (at most 4 KiB).
		return &modules.GuardAnswer{Source: "access:login", Endpoint: true, Write: func(w http.ResponseWriter, r *http.Request) int {
			return l.answerLogin(w, r, q.Website, q.Client, q.Own, q.Time)
		}}
	}
	decision, ok := l.decide(r, q.Website, q.Client, q.Own, q.Time)
	if !ok {
		return nil
	}
	if decision.Answer == access.AnswerPass {
		if decision.Stored.Protection.Password {
			stripSessionCookie(r)
		}
		return nil
	}
	return answerWithPage(decision, q)
}

// decideMaintenance decides r against the maintenance mode of website (FEAT-09).
// stopped is true when the website is in maintenance and the client is not
// from an own network: the answer is the maintenance page. It comes before
// the login form and the protection of the website.
func (l *AccessLockState) decideMaintenance(r *http.Request, website string, client netip.Addr, allowlisted bool) (decision AccessDecision, stopped bool) {
	maintenance := l.MaintenanceOf(website)
	if maintenance == nil {
		return AccessDecision{}, false
	}
	stored := &accesslock.StoredAccessProtection{Protection: maintenanceAsProtection(website, maintenance.Message)}
	in := access.Input{Protection: stored.Protection, Client: client, Allowlisted: allowlisted, Session: access.SessionNone}
	for _, path := range requestPaths(r) {
		in.Path = path
		if result := access.Decide(in); result.Answer != access.AnswerPass {
			return AccessDecision{Result: result, Stored: stored, Website: website}, true
		}
	}
	return AccessDecision{}, false
}

// decide decides r for website. ok is false when the website has no
// protection. A request passes only when every spelling of its path
// passes (the path as received and the path Caddy hands on, which differ
// after a rewrite).
func (l *AccessLockState) decide(r *http.Request, website string, client netip.Addr, allowlisted bool, now time.Time) (AccessDecision, bool) {
	stored := l.Lookup(website)
	if stored == nil {
		return AccessDecision{}, false
	}
	session := access.SessionNone
	if stored.Protection.Password {
		if c, err := r.Cookie(access.CookieName); err == nil {
			session = access.VerifySession(l.current.Load().Key, c.Value, website, stored.Epoch, now)
		}
	}
	in := access.Input{Protection: stored.Protection, Client: client, Allowlisted: allowlisted, Session: session}
	var first access.Result
	for i, path := range requestPaths(r) {
		in.Path = path
		result := access.Decide(in)
		if result.Answer != access.AnswerPass {
			return AccessDecision{Result: result, Stored: stored, Website: website}, true
		}
		if i == 0 {
			first = result
		}
	}
	return AccessDecision{Result: first, Stored: stored, Website: website}, true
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

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*AccessLockState) Destruct() error { return nil }

func answerWithPage(decision AccessDecision, q modules.GuardRequest) *modules.GuardAnswer {
	return &modules.GuardAnswer{Source: "access:" + decision.Answer, Write: func(w http.ResponseWriter, r *http.Request) int {
		WriteAccessPage(w, r, decision, "", q.Time)
		return decision.Status
	}}
}

// requestPaths returns the path as received (RequestURI) and the escaped
// path of r.URL when it differs.
func requestPaths(r *http.Request) []string {
	escaped := r.URL.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	raw := r.RequestURI
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") || raw == escaped {
		return []string{escaped}
	}
	return []string{raw, escaped}
}

// stripSessionCookie removes the session cookie from r before it goes to the app:
// the app has no use for it and should not log it.
func stripSessionCookie(r *http.Request) {
	lines := r.Header.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	found := false
	var keep []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			cookie := strings.TrimSpace(part)
			if cookie == "" {
				continue
			}
			if name, _, _ := strings.Cut(cookie, "="); name == access.CookieName {
				found = true
				continue
			}
			keep = append(keep, cookie)
		}
	}
	if !found {
		return
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

var _ modules.Guard = (*AccessLockState)(nil)
