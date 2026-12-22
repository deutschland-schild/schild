package impl

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// HTTP guards of the dashboard API: the Host check against DNS
// rebinding (FEAT-12), the Origin check of every change and the session/CSRF
// middleware. Handler in server.go wires them.

// ---------------------------------------------------------------- helpers

func writeJSON(w http.ResponseWriter, status int, v any) { dashboard.WriteJSON(w, status, v) }

func problem(w http.ResponseWriter, status int, code, detail string, errs []FieldError) {
	dashboard.WriteProblem(w, status, code, detail, errs)
}

func invalid(w http.ResponseWriter, detail string, errs ...FieldError) {
	dashboard.Invalid(w, detail, errs...)
}

func (s *DashboardService) internal(w http.ResponseWriter, err error) {
	dashboard.Internal(w, s.Log, err)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool { return dashboard.Decode(w, r, v) }

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func tsp(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	v := ts(t)
	return &v
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------- guards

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
	if loopbackHost(r.Host) {
		return false
	}
	return r.Header.Get("Origin") != "http://"+r.Host
}

// hostName is the host of a Host header or listen address: without port,
// brackets and trailing dot, in lower case.
func hostName(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func loopbackHost(hostport string) bool {
	host := hostName(hostport)
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// AllowedHostsKey is the config key named by the answer to a refused Host.
const AllowedHostsKey = "dashboard.allowed_hosts"

// hostAllowed is the Host check of the dashboard (FEAT-12). It stops DNS
// rebinding: a page on a foreign name that resolves to the dashboard's
// address would otherwise be the same origin for the browser. Allowed are
// localhost, every IP address (an address cannot be rebound: the browser's
// origin is then the dashboard itself, also behind a port mapping), the host
// of listen.dashboard and the names of dashboard.allowed_hosts. A request
// without Host (HTTP/1.0, no browser) passes.
func (s *DashboardService) hostAllowed(hostport string) bool {
	host := hostName(hostport)
	if host == "" || host == "localhost" {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if s.Listen != "" && host == hostName(s.Listen) {
		return true
	}
	if s.Config != nil {
		if c := s.Config(); c != nil {
			for _, h := range c.Dashboard.AllowedHosts {
				if host == hostName(h) {
					return true
				}
			}
		}
	}
	return false
}

// checkHost refuses requests for a host name the dashboard does not know.
// The health paths stay open for probes that send any name.
func (s *DashboardService) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || s.hostAllowed(r.Host) {
			next.ServeHTTP(w, r)
			return
		}
		name := hostName(r.Host)
		if len(name) > 80 {
			name = name[:80]
		}
		if s.Log != nil {
			ratelog.Warn(s.Log, "dashboard: request for a host name that is not allowed refused", "host", name, "config_key", AllowedHostsKey)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "schild dashboard: the host name %q is not allowed here.\n\n"+
			"Open the dashboard with localhost or the IP address of this server, or add the name to %s in schild.yaml and run schild reload:\n\n"+
			"dashboard:\n  allowed_hosts: [%q]\n", name, AllowedHostsKey, name)
	})
}

func sessionOf(r *http.Request) *store.Session {
	se, _ := r.Context().Value(ctxKey{}).(*store.Session)
	return se
}

func unsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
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

func (s *DashboardService) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		se := s.currentSession(r)
		if se == nil {
			problem(w, http.StatusUnauthorized, "unauthenticated", "Bitte melde dich an.", nil)
			return
		}
		if unsafeMethod(r.Method) {
			tok := r.Header.Get("X-CSRF-Token")
			if !originOK(r) || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(se.CSRF)) != 1 {
				problem(w, http.StatusForbidden, "csrf", "Die Sitzung passt nicht zu dieser Anfrage. Lade die Seite neu und versuch es noch einmal.", nil)
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, se)))
	})
}
