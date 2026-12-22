package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/passhash"
)

// ---------------------------------------------------------------- passwords

// HashPassword returns an encoded argon2id hash.
func HashPassword(pw string) string { return passhash.Hash(pw) }

// dummyHash makes a login for an unknown user cost as much as a wrong
// password, so timing does not tell which user names exist.
var dummyHash = sync.OnceValue(func() string { return HashPassword("schild-no-such-user") })

// CheckPassword verifies pw against an encoded argon2id hash.
func CheckPassword(encoded, pw string) bool { return passhash.Check(encoded, pw) }

// ---------------------------------------------------------------- sessions

type ctxKey struct{}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func (s *Server) sessionTTL() time.Duration {
	if s.Config != nil {
		if c := s.Config(); c != nil && c.Dashboard.SessionTTLMinutes > 0 {
			return time.Duration(c.Dashboard.SessionTTLMinutes) * time.Minute
		}
	}
	return 12 * time.Hour
}

// newSession draws a session of user and its token. The caller stores it
// (in the transaction of its change) and sets the cookie afterwards.
func (s *Server) newSession(user string) (*store.Session, string) {
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	t := base64.RawURLEncoding.EncodeToString(tok)
	now := s.now()
	return &store.Session{TokenHash: hashToken(t), User: user, CSRF: randHex(16), Created: now, Expires: now.Add(s.sessionTTL())}, t
}

// sessionCookie returns the Set-Cookie header of the session for this
// request. value "" with maxAge -1 clears it (logout).
//
// The Secure attribute is conditional by design (FEAT-12): the browser drops a
// Secure cookie that was set over plain HTTP, so the dashboard opened under
// http://localhost or http://<vpn address> would log the user in and out
// again on the next request if Secure were set unconditionally. secureCookie
// decides: Secure over TLS or behind a proxy that says so, not on loopback,
// and not when the browser states it loaded the page over plain HTTP.
// Keep the conditional Secure: making it unconditional breaks the local
// HTTP dashboard login (TestLoginOverPlainHTTPKeepsItsSession).
func sessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	c := &http.Cookie{Name: cookieName, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge}
	// Secure is set from the boolean decision rather than left at its false
	// default: the attribute is present in the header, and the value is the
	// same conditional decision as secureCookie(r).
	c.Secure = secureCookie(r)
	return c
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, sessionCookie(r, token, int(s.sessionTTL()/time.Second)))
}

// sessionStart is the entry of a session that starts: a sign-in, the first
// password, a changed password. The actor is the new session. The subject
// is the user without a name: every viewer sees a subject, the name of a
// person stands with the actor alone.
func (s *Server) sessionStart(r *http.Request, operation string, se *store.Session) auditlog.Entry {
	e := s.entry(r, "session.start", operation)
	e.Actor = auditlog.Dashboard(se.User, auditlog.SessionID(se.TokenHash))
	return e
}

func (s *Server) currentSession(r *http.Request) *store.Session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil
	}
	se, err := s.St.GetSession(r.Context(), hashToken(c.Value), s.now())
	if err != nil {
		return nil
	}
	return se
}

// whileSession ends a long-running answer (the monitoring stream) when its
// session ends: the session is checked at the start of a request only, and
// a logout, a password change, `schild dashboard reset-password` or the
// expiry must close an open stream as well. It cancels the request context,
// which the handler watches.
func (s *Server) whileSession(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		every := s.streamCheck
		if every <= 0 {
			every = 15 * time.Second
		}
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if s.currentSession(r) == nil {
						cancel()
						return
					}
				}
			}
		}()
		h(w, r.WithContext(ctx))
	}
}

func (s *Server) sessionView(se *store.Session) Session {
	return Session{Authenticated: true, FirstRun: false, User: se.User, Role: "admin", CSRFToken: se.CSRF, ExpiresAt: ts(se.Expires), Via: "password"}
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	if !s.St.HasUsers(r.Context()) {
		writeJSON(w, 200, Session{Authenticated: false, FirstRun: true})
		return
	}
	se := s.currentSession(r)
	if se == nil {
		writeJSON(w, 200, Session{Authenticated: false, FirstRun: false})
		return
	}
	writeJSON(w, 200, s.sessionView(se))
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var req SetupRequest
	if !originOK(r) {
		problem(w, http.StatusForbidden, "csrf", "Anfrage von einer fremden Seite.", nil)
		return
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	if s.St.HasUsers(ctx) {
		problem(w, http.StatusConflict, "conflict", "Das Passwort ist schon gesetzt. Melde dich an.", nil)
		return
	}
	// Always the code, also from loopback (FEAT-01): a process on this host or a
	// request a local proxy forwards without its headers is no proof of an
	// operator. Nobody with host access is locked out: the code is in the log.
	succeeded, ok := s.attempt(w, loginKey(r))
	if !ok {
		s.refused(r, "password.setup", "setupPassword")
		return
	}
	if !s.setupCodeOK(req.SetupCode) {
		s.refused(r, "password.setup", "setupPassword")
		problem(w, http.StatusForbidden, "forbidden", "Der Einrichtungscode stimmt nicht. Du findest ihn im Server-Log von schild.",
			[]FieldError{{Pointer: "/setup_code", Detail: "Code aus dem Server-Log eingeben"}})
		return
	}
	succeeded()
	if len(req.Password) < 12 || len(req.Password) > 256 {
		invalid(w, "Das Passwort braucht mindestens 12 Zeichen.", FieldError{Pointer: "/password", Detail: "mindestens 12 Zeichen"})
		return
	}
	// The first user, its session and their entries are one transaction.
	hash := HashPassword(req.Password)
	se, token := s.newSession("admin")
	var exists bool
	err := s.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.St.CreateFirstUser(ctx, store.User{Name: "admin", Hash: hash, Role: "admin"}); err != nil {
			exists = true
			return err
		}
		e := s.entry(r, "password.setup", "setupPassword")
		e.Actor = auditlog.Dashboard(se.User, auditlog.SessionID(se.TokenHash))
		e.After = map[string]any{"password": true}
		rec.Add(e, s.sessionStart(r, "setupPassword", se))
		return s.St.CreateSession(ctx, *se)
	})
	if exists {
		problem(w, http.StatusConflict, "conflict", "Das Passwort ist schon gesetzt. Melde dich an.", nil)
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := s.setupDone(ctx); err != nil && s.Log != nil {
		s.Log.Warn("dashboard: pending setup code not cleared", "err", err)
	}
	s.setSessionCookie(w, r, token)
	if s.Log != nil {
		s.Log.Info("dashboard password set")
	}
	writeJSON(w, 200, s.sessionView(se))
}

// loginKey is the peer address, for IPv6 its /64: one host usually owns a
// whole /64, so single addresses would each bring a fresh budget.
func loginKey(r *http.Request) string {
	p, _ := clientip.Peer(r.RemoteAddr)
	if p.IsValid() && !p.Is4() {
		if pre, err := p.Prefix(64); err == nil {
			return pre.String()
		}
	}
	return p.String()
}

// sessionKey is the attempt key of the password checks behind a session
// (password change, the confirmation of updateSettings): a stolen session
// gets a few guesses at the password, not an unlimited number, and the
// owner's other sessions and logins keep their own budget.
func sessionKey(se *store.Session) string { return "session:" + se.TokenHash }

// maxAttempts per key in the 15 minute window.
const maxAttempts = 5

// attempt takes one of the maxAttempts attempts of key before a password or
// setup code is checked. The attempt is taken under the lock, so parallel
// requests cannot all pass the limit before the first failure is counted
// (each password check takes a while). A failed check keeps it: it is the
// failure. A successful one gives it back with succeeded. Without an
// attempt left, attempt answers 429 itself and returns ok false.
func (s *Server) attempt(w http.ResponseWriter, key string) (succeeded func(), ok bool) {
	now := s.now()
	s.mu.Lock()
	var recent []time.Time
	for _, t := range s.loginFails[key] {
		if now.Sub(t) < 15*time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxAttempts {
		s.loginFails[key] = recent
		s.mu.Unlock()
		w.Header().Set("Retry-After", "900")
		problem(w, http.StatusTooManyRequests, "rate_limited", "Zu viele Versuche. Warte bitte 15 Minuten.", nil)
		return nil, false
	}
	s.loginFails[key] = append(recent, now)
	s.evictLoginFails()
	s.mu.Unlock()
	return func() { s.giveBack(key, now) }, true
}

// giveBack removes the attempt of key taken at t (a successful check).
func (s *Server) giveBack(key string, t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := s.loginFails[key]
	for i := len(ts) - 1; i >= 0; i-- {
		if ts[i].Equal(t) {
			ts = slices.Delete(ts, i, i+1)
			break
		}
	}
	if len(ts) == 0 {
		delete(s.loginFails, key)
		return
	}
	s.loginFails[key] = ts
}

// maxHashes bounds the argon2id password checks running at once (19 MiB of
// memory each), whatever the number of addresses that try to log in.
const maxHashes = 4

// checkPassword is CheckPassword within maxHashes; false when ctx ends
// while it waits.
func (s *Server) checkPassword(ctx context.Context, encoded, pw string) bool {
	select {
	case s.hashes <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-s.hashes }()
	return CheckPassword(encoded, pw)
}

// maxLoginKeys bounds the failed-login map.
const maxLoginKeys = 10000

// evictLoginFails keeps the map bounded without forgetting a running count:
// above the bound it drops keys with nothing left in the 15 minute window,
// then the key with the fewest attempts (oldest first among equals), so a
// key close to its limit outlives a flood of one-off addresses. Flushing the
// map instead would let 10,000 addresses reset the budget of every other
// one. Runs under s.mu, only when an attempt is taken and only above the
// bound, so its O(n) is cheap next to the password hash that follows.
func (s *Server) evictLoginFails() {
	if len(s.loginFails) <= maxLoginKeys {
		return
	}
	now := s.now()
	for k, ts := range s.loginFails {
		if n := len(ts); n == 0 || now.Sub(ts[n-1]) >= 15*time.Minute {
			delete(s.loginFails, k)
		}
	}
	for len(s.loginFails) > maxLoginKeys {
		var pick string
		var fails int
		var at time.Time
		for k, ts := range s.loginFails {
			t := ts[len(ts)-1]
			if pick == "" || len(ts) < fails || (len(ts) == fails && t.Before(at)) {
				pick, fails, at = k, len(ts), t
			}
		}
		delete(s.loginFails, pick)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !originOK(r) {
		problem(w, http.StatusForbidden, "csrf", "Anfrage von einer fremden Seite.", nil)
		return
	}
	var req LoginRequest
	if !decode(w, r, &req) {
		return
	}
	succeeded, ok := s.attempt(w, loginKey(r))
	if !ok {
		s.refused(r, "session.start", "login")
		return
	}
	user := req.User
	if user == "" {
		user = "admin"
	}
	u, err := s.St.GetUser(r.Context(), user)
	if err != nil {
		s.checkPassword(r.Context(), dummyHash(), req.Password) // same work as for a known user
	}
	if err != nil || !s.checkPassword(r.Context(), u.Hash, req.Password) {
		s.refused(r, "session.start", "login")
		problem(w, http.StatusUnauthorized, "unauthenticated", "Benutzername oder Passwort stimmen nicht.", []FieldError{{Pointer: "/password", Detail: "stimmt nicht"}})
		return
	}
	succeeded()
	se, token := s.newSession(u.Name)
	err = s.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		rec.Add(s.sessionStart(r, "login", se))
		return s.St.CreateSession(ctx, *se)
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	s.setSessionCookie(w, r, token)
	writeJSON(w, 200, s.sessionView(se))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	se := sessionOf(r)
	err := s.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		rec.Add(s.entry(r, "session.end", "logout"))
		return s.St.DeleteSession(ctx, se.TokenHash)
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

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req PasswordChange
	if !decode(w, r, &req) {
		return
	}
	se := sessionOf(r)
	succeeded, ok := s.attempt(w, sessionKey(se))
	if !ok {
		s.refused(r, "password.change", "changePassword")
		return
	}
	u, err := s.St.GetUser(r.Context(), se.User)
	if err != nil || !s.checkPassword(r.Context(), u.Hash, req.CurrentPassword) {
		s.refused(r, "password.change", "changePassword")
		problem(w, http.StatusUnauthorized, "unauthenticated", "Das aktuelle Passwort stimmt nicht.", []FieldError{{Pointer: "/current_password", Detail: "stimmt nicht"}})
		return
	}
	succeeded()
	if len(req.NewPassword) < 12 || len(req.NewPassword) > 256 {
		invalid(w, "Das neue Passwort braucht mindestens 12 Zeichen.", FieldError{Pointer: "/new_password", Detail: "mindestens 12 Zeichen"})
		return
	}
	// The new password ends every session of the user; the one that goes
	// on is a new session, stored with the change.
	hash := HashPassword(req.NewPassword)
	next, token := s.newSession(se.User)
	err = s.Audit.Tx(r.Context(), func(ctx context.Context, rec *auditlog.Rec) error {
		if err := s.St.SetPassword(ctx, se.User, hash); err != nil {
			return err
		}
		e := s.entry(r, "password.change", "changePassword")
		e.Before, e.After = map[string]any{"password": true}, map[string]any{"password": false}
		rec.Add(e, s.sessionStart(r, "changePassword", next))
		return s.St.CreateSession(ctx, *next)
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	s.setSessionCookie(w, r, token)
	w.WriteHeader(http.StatusNoContent)
}

// NewSetupCode returns a one-time setup code (printed to the server log).
func NewSetupCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	out := make([]byte, 0, 14)
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(c)%len(alphabet)])
	}
	return string(out)
}
