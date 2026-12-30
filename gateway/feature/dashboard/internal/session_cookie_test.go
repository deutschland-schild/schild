package internal

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSessionCookieOverPlainHTTP: a browser that reached the dashboard over
// plain HTTP on a VPN or LAN address must get a cookie it keeps. A Secure
// cookie set over plain HTTP is dropped by every browser, so the login would
// succeed and the next request would be logged out again (FEAT-12).
func TestSessionCookieOverPlainHTTP(t *testing.T) {
	cases := []struct {
		name   string
		host   string
		origin string
		proto  string // X-Forwarded-Proto
		tls    bool
		want   bool
	}{
		{name: "loopback address", host: "127.0.0.1:8788", origin: "http://127.0.0.1:8788", want: false},
		{name: "localhost", host: "localhost:8788", origin: "http://localhost:8788", want: false},
		{name: "ipv6 loopback", host: "[::1]:8788", origin: "http://[::1]:8788", want: false},
		{name: "vpn address, plain http browser", host: "10.8.0.1:8788", origin: "http://10.8.0.1:8788", want: false},
		{name: "vpn name, plain http browser", host: "gateway.vpn.example:8788", origin: "http://gateway.vpn.example:8788", want: false},
		{name: "tls on the dashboard port", host: "10.8.0.1:8788", origin: "https://10.8.0.1:8788", tls: true, want: true},
		{name: "https origin behind a tls proxy", host: "schild.example", origin: "https://schild.example", want: true},
		{name: "https origin behind a tls proxy on loopback", host: "localhost:8443", origin: "https://localhost:8443", want: true},
		{name: "proxy says https", host: "schild.example", origin: "http://schild.example", proto: "https", want: true},
		{name: "proxy says https on loopback", host: "127.0.0.1:8788", proto: "https", want: true},
		{name: "no origin, not loopback", host: "10.8.0.1:8788", want: true},
		{name: "no origin, loopback", host: "127.0.0.1:8788", want: false},
		{name: "foreign plain origin does not lower it", host: "10.8.0.1:8788", origin: "http://other.example", want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://"+c.host+"/api/v0/auth/login", nil)
			r.Host = c.host
			if c.origin != "" {
				r.Header.Set("Origin", c.origin)
			}
			if c.proto != "" {
				r.Header.Set("X-Forwarded-Proto", c.proto)
			}
			if c.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if got := secureCookie(r); got != c.want {
				t.Fatalf("Secure = %v, want %v", got, c.want)
			}
		})
	}
}

// TestSessionCookie: the cookie the login and the logout send. The set cookie
// has the session attributes; the clear cookie has an empty value and MaxAge
// -1 and the same Secure decision as the set cookie (a browser would not
// clear a Secure cookie over plain HTTP otherwise). Secure stays conditional
// by FEAT-12: on loopback and over plain HTTP the cookie is not Secure, or the
// browser drops it.
func TestSessionCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8788/api/v0/auth/login", nil)
	r.Host = "127.0.0.1:8788"
	set := sessionCookie(r, "tok", 3600)
	if set.Name != cookieName || set.Value != "tok" || set.Path != "/" || !set.HttpOnly ||
		set.SameSite != http.SameSiteStrictMode || set.MaxAge != 3600 || set.Secure {
		t.Fatalf("set cookie %+v", set)
	}
	clear := sessionCookie(r, "", -1)
	if clear.Name != cookieName || clear.Value != "" || clear.MaxAge != -1 || clear.Secure != set.Secure ||
		clear.HttpOnly != set.HttpOnly || clear.SameSite != set.SameSite {
		t.Fatalf("clear cookie %+v", clear)
	}

	// TLS on the connection: both cookies are Secure, and the clear cookie
	// still carries the same Secure decision.
	rt := httptest.NewRequest(http.MethodPost, "https://10.8.0.1:8788/api/v0/auth/logout", nil)
	rt.Host = "10.8.0.1:8788"
	rt.TLS = &tls.ConnectionState{}
	if s := sessionCookie(rt, "tok", 3600); !s.Secure {
		t.Fatalf("TLS set cookie without Secure: %+v", s)
	}
	if c := sessionCookie(rt, "", -1); !c.Secure {
		t.Fatalf("TLS clear cookie without Secure: %+v", c)
	}
}
