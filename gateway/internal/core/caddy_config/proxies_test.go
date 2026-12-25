package caddy_config

import (
	"slices"
	"strings"
	"testing"
)

func TestProxiesInFront(t *testing.T) {
	const site = "http://a.example.test:8081 {\n\trespond ok\n}\nhttp://b.example.test:8082 {\n\trespond ok\n}\n"
	for name, c := range map[string]struct {
		options          string
		trusted, headers []string
		refused          string
	}{
		"none":           {options: "auto_https off"},
		"every server":   {options: "servers {\n\t\ttrusted_proxies static 192.0.2.0/24 2001:db8::1\n\t\tclient_ip_headers X-Real-IP\n\t}", trusted: []string{"192.0.2.0/24", "2001:db8::1"}, headers: []string{"X-Real-IP"}},
		"one server":     {options: "servers :8081 {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}", trusted: []string{"192.0.2.0/24"}},
		"two that agree": {options: "servers :8081 {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}\n\tservers :8082 {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}", trusted: []string{"192.0.2.0/24"}},
		"two that do not": {options: "servers :8081 {\n\t\ttrusted_proxies static 192.0.2.0/24\n\t}\n\tservers :8082 {\n\t\ttrusted_proxies static 192.0.2.7\n\t}",
			refused: "two `servers` options differ"},
	} {
		got, err := proxiesInFront(adapt(t, "{\n\t"+c.options+"\n}\n"+site))
		if c.refused != "" {
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || !slices.Equal(got.Trusted, c.trusted) || !slices.Equal(got.Headers, c.headers) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	if _, err := proxiesInFront([]byte(`{"apps":{"http":{"servers":{"srv0":{"trusted_proxies":{"source":"cloud"}}}}}}`)); err == nil || !strings.Contains(err.Error(), "trusted_proxies static") {
		t.Errorf("proxies whose addresses schild does not know: %v", err)
	}
}
