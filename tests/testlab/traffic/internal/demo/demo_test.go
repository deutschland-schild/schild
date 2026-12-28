package demo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/testlab/traffic/internal/req"
)

var documentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
}

func first(n int, seed int64) []Step {
	var out []Step
	for step := range Background(seed) {
		if out = append(out, step); len(out) == n {
			break
		}
	}
	return out
}

func TestSenderRefusesOtherMachines(t *testing.T) {
	for _, address := range []string{"192.0.2.1:80", "0.0.0.0:80", "[2001:db8::1]:80", "example.com:80"} {
		if _, err := NewSender(address); !errors.Is(err, errNotThisMachine) {
			t.Errorf("NewSender(%s) = %v, want a refusal", address, err)
		}
	}
	// The connection refuses too, also when the address is another one than NewSender has seen.
	s, err := NewSender("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	s.gateway = "192.0.2.1:80"
	if _, _, err := s.send(t.Context(), get(Shop, "/", "192.0.2.7", "ua", "*/*")); !errors.Is(err, errNotThisMachine) {
		t.Errorf("send to 192.0.2.1 = %v, want a refusal", err)
	}
}

func TestSenderNamesWebsiteAndClientAndFollowsNoRedirect(t *testing.T) {
	var host, client string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, client = r.Host, r.Header.Get("X-Forwarded-For")
		http.Redirect(w, r, "http://192.0.2.1/", http.StatusFound)
	}))
	defer server.Close()
	s, err := NewSender(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	status, _, err := s.send(t.Context(), get(Shop, "/", "192.0.2.7", "ua", "*/*"))
	if err != nil || status != http.StatusFound || host != Shop || client != "192.0.2.7" {
		t.Errorf("status %d, host %q, client %q, error %v", status, host, client, err)
	}
	if _, _, err := s.send(t.Context(), req.Request{Method: "GET", Site: Shop, Path: "/"}); err == nil {
		t.Error("a request without a client address was sent")
	}
}

func TestTrafficIsReproducibleAndFromDocumentationRanges(t *testing.T) {
	traffic := map[string]func(seed int64) []Step{"everyday": func(seed int64) []Step { return first(5000, seed) }}
	for _, scene := range Scenes() {
		traffic[scene.Name] = scene.Steps
	}
	var websites []string
	for _, website := range Websites() {
		websites = append(websites, website.Name)
	}
	for name, steps := range traffic {
		got := steps(7)
		if !reflect.DeepEqual(got, steps(7)) {
			t.Errorf("%s: the same seed gives other requests", name)
		}
		for _, step := range got {
			client := netip.MustParseAddr(step.Request.SrcIP)
			if !slices.ContainsFunc(documentationRanges, func(p netip.Prefix) bool { return p.Contains(client) }) {
				t.Fatalf("%s: client %s is in no documentation range", name, client)
			}
			if !slices.Contains(websites, step.Request.Site) {
				t.Fatalf("%s: no website %q", name, step.Request.Site)
			}
		}
	}
}

// A blocked attacker must not be somebody of the everyday traffic.
func TestAttackersAreNotInTheEverydayTraffic(t *testing.T) {
	everyday := map[string]bool{}
	for _, step := range first(20000, 1) {
		everyday[step.Request.SrcIP] = true
	}
	for seed := range int64(200) {
		for i := range 12 {
			if a := attacker(seed, i); everyday[a] || !netip.MustParseAddr(a).IsValid() {
				t.Fatalf("attacker(%d, %d) = %s is a client of the everyday traffic", seed, i, a)
			}
		}
	}
}

func TestEverydayPagesExist(t *testing.T) {
	handlers := map[string]http.Handler{}
	for _, website := range Websites() {
		handlers[website.Name] = website.Handler
	}
	seen := map[string]bool{}
	gone, cancel := context.WithCancel(t.Context())
	cancel() // a client that has gone does not wait for a slow page
	for _, step := range first(5000, 1) {
		r := step.Request
		if seen[r.Site+r.Path] || r.Method != http.MethodGet {
			continue
		}
		seen[r.Site+r.Path] = true
		w := httptest.NewRecorder()
		handlers[r.Site].ServeHTTP(w, httptest.NewRequestWithContext(gone, r.Method, r.Path, nil))
		if w.Code == http.StatusNotFound {
			t.Errorf("%s%s does not exist", r.Site, r.Path)
		}
	}
}

func TestShopRefusesWrongLogins(t *testing.T) {
	for password, want := range map[string]int{customerPassword: http.StatusSeeOther, "wrong": http.StatusUnauthorized} {
		r := login("192.0.2.7", "ua", customerName, password)
		httpReq := httptest.NewRequestWithContext(t.Context(), r.Method, r.Path, strings.NewReader(string(r.Body)))
		httpReq.Header.Set("Content-Type", r.Headers["Content-Type"])
		w := httptest.NewRecorder()
		shop().ServeHTTP(w, httpReq)
		if w.Code != want {
			t.Errorf("login with password %q: %d, want %d", password, w.Code, want)
		}
	}
}

func TestCaddyfileHasTheWebsitesAndAddresses(t *testing.T) {
	b, err := os.ReadFile("../../demo/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	caddyfile := string(b)
	want := []string{"dashboard " + DashboardAddress, "metrics " + metricsAddress}
	port := strings.TrimPrefix(GatewayAddress, "127.0.0.1")
	for _, website := range Websites() {
		want = append(want, "http://"+website.Name+port+", http://"+website.Alias+port+" {", "reverse_proxy "+website.Listen)
	}
	for _, line := range want {
		if !strings.Contains(caddyfile, line) {
			t.Errorf("demo/Caddyfile has no %q", line)
		}
	}
}
