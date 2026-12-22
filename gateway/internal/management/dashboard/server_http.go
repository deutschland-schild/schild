package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// HTTP guards and response helpers of the dashboard API: the strict JSON
// body decoder, the problem/JSON writers, the Host check against DNS
// rebinding (FEAT-12), the Origin check of every change and the session/CSRF
// middleware. Handler in server.go wires them.

// ---------------------------------------------------------------- helpers

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

var titles = map[string]string{
	"unauthenticated": "Not logged in", "csrf": "CSRF token missing or wrong", "forbidden": "Forbidden", "not_found": "Not found",
	"conflict": "Conflict", "invalid": "Invalid input", "rate_limited": "Too many attempts", "internal": "Internal error",
	"config_limit": "Set in schild.yaml",
}

func problem(w http.ResponseWriter, status int, code, detail string, errs []FieldError) {
	t := titles[code]
	if t == "" {
		t = http.StatusText(status)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Type: "https://schild.invalid/problems/" + code, Title: t, Status: status, Detail: detail, Code: code, Errors: errs})
}

func invalid(w http.ResponseWriter, detail string, errs ...FieldError) {
	problem(w, http.StatusBadRequest, "invalid", detail, errs)
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	if s.Log != nil {
		ratelog.Error(s.Log, "dashboard", "err", err)
	}
	problem(w, http.StatusInternalServerError, "internal", "Das hat nicht geklappt. Versuch es bitte noch einmal; Details stehen im Server-Log.", nil)
}

// bodyReadTimeout bounds reading a request body (at most 1 MiB). The
// dashboard server sets only ReadHeaderTimeout (a ReadTimeout would also
// end the event stream), so without it a client could hold a connection,
// login and setup included, by sending its body a byte at a time.
var bodyReadTimeout = 30 * time.Second

// decode reads a JSON body strictly (unknown fields are errors).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	// The whole body (at most 1 MiB) must arrive within bodyReadTimeout.
	// The deadline is lifted once the body is read: net/http then watches
	// the connection with a background read, and a deadline that expired
	// would cancel the request's context while the handler still works.
	// After a failed read it stays, so the server does not wait for the
	// rest of a stalled body either. Writers without deadlines (tests)
	// report ErrNotSupported.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	body := http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		_, err = io.Copy(io.Discard, body)
	}
	if err != nil {
		var ute *json.UnmarshalTypeError
		var fe []FieldError
		if errors.As(err, &ute) && ute.Field != "" {
			fe = append(fe, FieldError{Pointer: "/" + strings.ReplaceAll(ute.Field, ".", "/"), Detail: "falscher Typ"})
		} else if f, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			fe = append(fe, FieldError{Pointer: "/" + strings.Trim(f, `"`), Detail: "unbekanntes Feld"})
		}
		invalid(w, "Die Anfrage ist kein gültiges JSON für diese Schnittstelle.", fe...)
		return false
	}
	_ = rc.SetReadDeadline(time.Time{})
	return true
}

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
func (s *Server) hostAllowed(hostport string) bool {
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
func (s *Server) checkHost(next http.Handler) http.Handler {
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
			"Open the dashboard with localhost or the IP address of this server, or add the name to %s in schild.yaml and restart schild:\n\n"+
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

func (s *Server) auth(next http.HandlerFunc) http.Handler {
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
