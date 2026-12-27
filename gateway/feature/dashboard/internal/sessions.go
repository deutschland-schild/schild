package internal

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	dashboardconfig "github.com/deutschland-schild/schild/gateway/feature/dashboard/config"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal/stored_accounts"
)

// Session is the answer of getSession, setupPassword and login.
type Session struct {
	Authenticated bool   `json:"authenticated"`
	FirstRun      bool   `json:"first_run"`
	User          string `json:"user,omitempty"`
	Role          string `json:"role,omitempty"`
	CSRFToken     string `json:"csrf_token,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	Via           string `json:"via,omitempty"`
	// Modules are the names of the modules of this build. The pages say so where one is
	// missing, instead of switches that have no effect.
	Modules []string `json:"modules,omitempty"`
}

type sessionContextKey struct{}

const cookieName = "schild_session"

// newSession draws a session of user and its token. The caller stores it
// (in the transaction of its change) and sets the cookie afterwards.
func (s *DashboardService) newSession(user string) (*stored_accounts.Session, string) {
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	token := base64.RawURLEncoding.EncodeToString(random)
	now := s.now()
	return &stored_accounts.Session{TokenHash: hashSessionToken(token), User: user, CSRF: randomHex(16), Created: now, Expires: now.Add(s.sessionTTL())}, token
}

func hashSessionToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// sessionTTL is dashboard.session_ttl_minutes, 12 h without it.
func (s *DashboardService) sessionTTL() time.Duration {
	return time.Duration(cmp.Or(s.settings.SessionTTLMinutes, dashboardconfig.DefaultSessionTTLMinutes)) * time.Minute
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

func (s *DashboardService) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, sessionCookie(r, token, int(s.sessionTTL()/time.Second)))
}

// secureCookie decides the Secure attribute of the session cookie (FEAT-12).
//
// Secure whenever the browser reached the dashboard over HTTPS: TLS on this
// connection, a proxy that says so, or an https Origin. Not Secure on
// loopback, and not when the browser itself says it is on plain HTTP on this
// very host (Origin http://<Host>, a VPN or LAN address): browsers drop a
// Secure cookie set over plain HTTP, so the login would succeed and the next
// request would be logged out again. Leaving the attribute off there takes
// nothing away, the cookie already travels in the clear. Without an Origin
// (no browser) the cookie stays Secure outside loopback, as before.
func secureCookie(r *http.Request) bool {
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	// A proxy on this machine that ends TLS and says nothing about it: the browser does.
	if r.Header.Get("Origin") == "https://"+r.Host {
		return true
	}
	if loopbackHost(r.Host) {
		return false
	}
	return r.Header.Get("Origin") != "http://"+r.Host
}

// currentSession is nil without a session, or with one that has ended.
func (s *DashboardService) currentSession(r *http.Request) *stored_accounts.Session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil
	}
	session, err := s.accounts.GetSession(r.Context(), hashSessionToken(c.Value), s.now())
	if err != nil {
		return nil
	}
	return session
}

// requireSession lets a call pass only with a session, and a change only from a page of
// this dashboard: with its Origin and with the CSRF token of the session.
func (s *DashboardService) requireSession(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := s.currentSession(r)
		if session == nil {
			problem(w, http.StatusUnauthorized, "unauthenticated", "Bitte melde dich an.", nil)
			return
		}
		if unsafeMethod(r.Method) {
			token := r.Header.Get("X-CSRF-Token")
			if !originOK(r) || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(session.CSRF)) != 1 {
				problem(w, http.StatusForbidden, "csrf", "Die Sitzung passt nicht zu dieser Anfrage. Lade die Seite neu und versuch es noch einmal.", nil)
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
	})
}

// sessionOf is the session requireSession found, nil on a route without it.
func sessionOf(r *http.Request) *stored_accounts.Session {
	session, _ := r.Context().Value(sessionContextKey{}).(*stored_accounts.Session)
	return session
}

// originOK rejects cross-site requests: when a browser sends Origin it must
// be this dashboard.
func originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	return o == "http://"+r.Host || o == "https://"+r.Host
}

func unsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// whileSession ends a long-running answer (the monitoring stream) when its
// session ends: the session is checked at the start of a request only, and
// a logout, a password change, `schild dashboard reset-password` or the
// expiry must close an open stream as well. It cancels the request context,
// which the handler watches. The end of the config ends it too.
func (s *DashboardService) whileSession(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		every := s.streamCheckInterval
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
				case <-s.stopping:
					cancel()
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

func (s *DashboardService) sessionView(session *stored_accounts.Session) Session {
	return Session{Authenticated: true, FirstRun: false, User: session.User, Role: "admin", CSRFToken: session.CSRF, ExpiresAt: timeText(session.Expires), Via: "password",
		Modules: s.modulesOfBuild()}
}

// modulesOfBuild are the names of the modules of this build, sorted and without "schild.". A
// config runs all of them, also those it does not name.
func (s *DashboardService) modulesOfBuild() []string {
	var settings struct {
		Modules map[string]json.RawMessage `json:"modules"`
	}
	_ = json.Unmarshal(s.core.SettingsJSON(), &settings) // the core made it
	return slices.Sorted(maps.Keys(settings.Modules))
}

func (s *DashboardService) getSession(w http.ResponseWriter, r *http.Request) {
	if !s.accounts.HasUsers(r.Context()) {
		writeJSON(w, 200, Session{Authenticated: false, FirstRun: true})
		return
	}
	session := s.currentSession(r)
	if session == nil {
		writeJSON(w, 200, Session{Authenticated: false, FirstRun: false})
		return
	}
	writeJSON(w, 200, s.sessionView(session))
}
