package impl

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// setupRequest is the body of setupPassword.
type setupRequest struct {
	SetupCode string `json:"setup_code,omitempty"`
	Password  string `json:"password"`
}

// loginRequest is the body of login. Without user it is admin.
type loginRequest struct {
	User     string `json:"user,omitempty"`
	Password string `json:"password"`
}

// passwordChangeRequest is the body of changePassword.
type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// unknownUserHash makes a login for an unknown user cost as much as a wrong
// password, so timing does not tell which user names exist.
var unknownUserHash = sync.OnceValue(func() string { return passhash.Hash("schild-no-such-user") })

// newSessionStartEntry is the entry of a session that starts: a sign-in, the first
// password, a changed password. The actor is the new session. The subject
// is the user without a name: every viewer sees a subject, the name of a
// person stands with the actor alone.
func (s *DashboardService) newSessionStartEntry(r *http.Request, operation string, session *stored_accounts.Session) audit_log.AuditEntry {
	e := s.newAuditEntry(r, "session.start", operation)
	e.Actor = audit_log.Dashboard(session.User, audit_log.SessionID(session.TokenHash))
	return e
}

// setup sets the first password and logs in.
func (s *DashboardService) setup(w http.ResponseWriter, r *http.Request) {
	var req setupRequest
	if !originOK(r) {
		problem(w, http.StatusForbidden, "csrf", "Anfrage von einer fremden Seite.", nil)
		return
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	if s.accounts.HasUsers(ctx) {
		problem(w, http.StatusConflict, "conflict", "Das Passwort ist schon gesetzt. Melde dich an.", nil)
		return
	}
	// Always the code, also from loopback (FEAT-01): a process on this host or a
	// request a local proxy forwards without its headers is no proof of an
	// operator. Nobody with host access is locked out: the code is in the log.
	succeeded, ok := s.takeAttempt(w, loginAttemptKey(r))
	if !ok {
		s.countRefusedCall(r, "password.setup", "setupPassword")
		return
	}
	if !s.state.setupCode.Matches(req.SetupCode) {
		s.countRefusedCall(r, "password.setup", "setupPassword")
		problem(w, http.StatusForbidden, "forbidden", "Der Einrichtungscode stimmt nicht. Du findest ihn im Server-Log von schild.",
			[]dashboard.FieldError{{Pointer: "/setup_code", Detail: "Code aus dem Server-Log eingeben"}})
		return
	}
	succeeded()
	if len(req.Password) < 12 || len(req.Password) > 256 {
		invalid(w, "Das Passwort braucht mindestens 12 Zeichen.", dashboard.FieldError{Pointer: "/password", Detail: "mindestens 12 Zeichen"})
		return
	}
	// The first user, its session and their entries are one transaction.
	hash := passhash.Hash(req.Password)
	session, token := s.newSession("admin")
	var exists bool
	err := s.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		if err := s.accounts.CreateFirstUser(ctx, stored_accounts.User{Name: "admin", Hash: hash, Role: "admin"}); err != nil {
			exists = true
			return err
		}
		e := s.newAuditEntry(r, "password.setup", "setupPassword")
		e.Actor = audit_log.Dashboard(session.User, audit_log.SessionID(session.TokenHash))
		e.After = map[string]any{"password": true}
		rec.Add(e, s.newSessionStartEntry(r, "setupPassword", session))
		return s.accounts.CreateSession(ctx, *session)
	})
	if exists {
		problem(w, http.StatusConflict, "conflict", "Das Passwort ist schon gesetzt. Melde dich an.", nil)
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := s.state.setupCode.Used(ctx); err != nil && s.log != nil {
		s.log.Warn("dashboard: pending setup code not cleared", "err", err)
	}
	s.setSessionCookie(w, r, token)
	if s.log != nil {
		s.log.Info("dashboard password set")
	}
	writeJSON(w, 200, s.sessionView(session))
}

// loginAttemptKey is the peer address, for IPv6 its /64: one host usually owns a
// whole /64, so single addresses would each bring a fresh budget.
func loginAttemptKey(r *http.Request) string {
	peer, _ := clientip.Peer(r.RemoteAddr)
	if peer.IsValid() && !peer.Is4() {
		if network, err := peer.Prefix(64); err == nil {
			return network.String()
		}
	}
	return peer.String()
}

// sessionAttemptKey is the attempt key of the password checks behind a session
// (password change, the confirmation of updateSettings): a stolen session
// gets a few guesses at the password, not an unlimited number, and the
// owner's other sessions and logins keep their own budget.
func sessionAttemptKey(session *stored_accounts.Session) string {
	return "session:" + session.TokenHash
}

// maxAttempts per key in the 15 minute window.
const maxAttempts = 5

// takeAttempt takes one of the maxAttempts attempts of key before a password or
// setup code is checked. The attempt is taken under the lock, so parallel
// requests cannot all pass the limit before the first failure is counted
// (each password check takes a while). A failed check keeps it: it is the
// failure. A successful one gives it back with succeeded. Without an
// attempt left, takeAttempt answers 429 itself and returns ok false.
func (s *DashboardService) takeAttempt(w http.ResponseWriter, key string) (succeeded func(), ok bool) {
	now := s.now()
	s.state.lock.Lock()
	var recent []time.Time
	for _, t := range s.state.attempts[key] {
		if now.Sub(t) < 15*time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxAttempts {
		s.state.attempts[key] = recent
		s.state.lock.Unlock()
		w.Header().Set("Retry-After", "900")
		problem(w, http.StatusTooManyRequests, "rate_limited", "Zu viele Versuche. Warte bitte 15 Minuten.", nil)
		return nil, false
	}
	s.state.attempts[key] = append(recent, now)
	s.evictAttempts()
	s.state.lock.Unlock()
	return func() { s.giveAttemptBack(key, now) }, true
}

// giveAttemptBack removes the attempt of key taken at t (a successful check).
func (s *DashboardService) giveAttemptBack(key string, t time.Time) {
	s.state.lock.Lock()
	defer s.state.lock.Unlock()
	times := s.state.attempts[key]
	for i := len(times) - 1; i >= 0; i-- {
		if times[i].Equal(t) {
			times = slices.Delete(times, i, i+1)
			break
		}
	}
	if len(times) == 0 {
		delete(s.state.attempts, key)
		return
	}
	s.state.attempts[key] = times
}

// maxPasswordChecks bounds the argon2id password checks running at once (19 MiB of
// memory each), whatever the number of addresses that try to log in.
const maxPasswordChecks = 4

// checkPassword waits while maxPasswordChecks others run; false when ctx ends
// before it is its turn.
func (s *DashboardService) checkPassword(ctx context.Context, encoded, pw string) bool {
	select {
	case s.state.passwordChecks <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-s.state.passwordChecks }()
	return passhash.Check(encoded, pw)
}

// maxAttemptKeys bounds DashboardState.attempts.
const maxAttemptKeys = 10000

// evictAttempts keeps the map bounded without forgetting a running count:
// above the bound it drops keys with nothing left in the 15 minute window,
// then the key with the fewest attempts (oldest first among equals), so a
// key close to its limit outlives a flood of one-off addresses. Flushing the
// map instead would let 10,000 addresses reset the budget of every other
// one. DashboardState.lock is held. It runs only when an attempt is taken and only
// above the bound, so its O(n) is cheap next to the password hash that follows.
func (s *DashboardService) evictAttempts() {
	if len(s.state.attempts) <= maxAttemptKeys {
		return
	}
	now := s.now()
	for key, times := range s.state.attempts {
		if n := len(times); n == 0 || now.Sub(times[n-1]) >= 15*time.Minute {
			delete(s.state.attempts, key)
		}
	}
	for len(s.state.attempts) > maxAttemptKeys {
		var keyToDrop string
		var fewest int
		var oldest time.Time
		for key, times := range s.state.attempts {
			last := times[len(times)-1]
			if keyToDrop == "" || len(times) < fewest || (len(times) == fewest && last.Before(oldest)) {
				keyToDrop, fewest, oldest = key, len(times), last
			}
		}
		delete(s.state.attempts, keyToDrop)
	}
}

func (s *DashboardService) login(w http.ResponseWriter, r *http.Request) {
	if !originOK(r) {
		problem(w, http.StatusForbidden, "csrf", "Anfrage von einer fremden Seite.", nil)
		return
	}
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	succeeded, ok := s.takeAttempt(w, loginAttemptKey(r))
	if !ok {
		s.countRefusedCall(r, "session.start", "login")
		return
	}
	user := req.User
	if user == "" {
		user = "admin"
	}
	u, err := s.accounts.GetUser(r.Context(), user)
	if err != nil {
		s.checkPassword(r.Context(), unknownUserHash(), req.Password) // same work as for a known user
	}
	if err != nil || !s.checkPassword(r.Context(), u.Hash, req.Password) {
		s.countRefusedCall(r, "session.start", "login")
		problem(w, http.StatusUnauthorized, "unauthenticated", "Benutzername oder Passwort stimmen nicht.", []dashboard.FieldError{{Pointer: "/password", Detail: "stimmt nicht"}})
		return
	}
	succeeded()
	session, token := s.newSession(u.Name)
	err = s.audit.Tx(r.Context(), func(ctx context.Context, rec *audit_log.Rec) error {
		rec.Add(s.newSessionStartEntry(r, "login", session))
		return s.accounts.CreateSession(ctx, *session)
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	s.setSessionCookie(w, r, token)
	writeJSON(w, 200, s.sessionView(session))
}

func (s *DashboardService) logout(w http.ResponseWriter, r *http.Request) {
	session := sessionOf(r)
	err := s.audit.Tx(r.Context(), func(ctx context.Context, rec *audit_log.Rec) error {
		rec.Add(s.newAuditEntry(r, "session.end", "logout"))
		return s.accounts.DeleteSession(ctx, session.TokenHash)
	})
	if err != nil {
		// The session still stands: say so, and keep the cookie, so the
		// user can try again.
		s.internal(w, err)
		return
	}
	http.SetCookie(w, sessionCookie(r, "", -1))
	w.WriteHeader(http.StatusNoContent)
}

func (s *DashboardService) changePassword(w http.ResponseWriter, r *http.Request) {
	var req passwordChangeRequest
	if !decode(w, r, &req) {
		return
	}
	session := sessionOf(r)
	succeeded, ok := s.takeAttempt(w, sessionAttemptKey(session))
	if !ok {
		s.countRefusedCall(r, "password.change", "changePassword")
		return
	}
	u, err := s.accounts.GetUser(r.Context(), session.User)
	if err != nil || !s.checkPassword(r.Context(), u.Hash, req.CurrentPassword) {
		s.countRefusedCall(r, "password.change", "changePassword")
		problem(w, http.StatusUnauthorized, "unauthenticated", "Das aktuelle Passwort stimmt nicht.", []dashboard.FieldError{{Pointer: "/current_password", Detail: "stimmt nicht"}})
		return
	}
	succeeded()
	if len(req.NewPassword) < 12 || len(req.NewPassword) > 256 {
		invalid(w, "Das neue Passwort braucht mindestens 12 Zeichen.", dashboard.FieldError{Pointer: "/new_password", Detail: "mindestens 12 Zeichen"})
		return
	}
	// The new password ends every session of the user; the one that goes
	// on is a new session, stored with the change.
	hash := passhash.Hash(req.NewPassword)
	next, token := s.newSession(session.User)
	err = s.audit.Tx(r.Context(), func(ctx context.Context, rec *audit_log.Rec) error {
		if err := s.accounts.SetPassword(ctx, session.User, hash); err != nil {
			return err
		}
		e := s.newAuditEntry(r, "password.change", "changePassword")
		e.Before, e.After = map[string]any{"password": true}, map[string]any{"password": false}
		rec.Add(e, s.newSessionStartEntry(r, "changePassword", next))
		return s.accounts.CreateSession(ctx, *next)
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	s.setSessionCookie(w, r, token)
	w.WriteHeader(http.StatusNoContent)
}
