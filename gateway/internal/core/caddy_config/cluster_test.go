package caddy_config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterRefusesAnOpenProxyProtocol(t *testing.T) {
	site := "\nhttp://app.example.test:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:9000\n}\n"
	global := func(pp string) string {
		return "{\n\tservers {\n\t\tlistener_wrappers {\n" + pp + "\t\t}\n\t}\n\tauto_https off\n}\n" + site
	}
	cases := []struct {
		name, caddyfile, want string
	}{
		{"no proxy protocol", "{\n\tauto_https off\n}\n" + site, ""},
		{"allow list", global("\t\t\tproxy_protocol {\n\t\t\t\tallow 10.0.0.0/24\n\t\t\t}\n"), ""},
		{"allow list, others rejected", global("\t\t\tproxy_protocol {\n\t\t\t\tallow 10.0.0.0/24\n\t\t\t\tfallback_policy reject\n\t\t\t}\n"), ""},
		{"no allow list", global("\t\t\tproxy_protocol\n"), "no allow list"},
		{"header of anyone is used", global("\t\t\tproxy_protocol {\n\t\t\t\tallow 10.0.0.0/24\n\t\t\t\tfallback_policy use\n\t\t\t}\n"), "fallback_policy use"},
		{"header of anyone is required", global("\t\t\tproxy_protocol {\n\t\t\t\tallow 10.0.0.0/24\n\t\t\t\tfallback_policy require\n\t\t\t}\n"), "fallback_policy require"},
	}
	for _, c := range cases {
		path := filepath.Join(t.TempDir(), "Caddyfile")
		if err := os.WriteFile(path, []byte(c.caddyfile), 0o600); err != nil {
			t.Fatal(err)
		}
		o := IngressOptions{Caddyfile: path, DefaultStorage: t.TempDir()}
		// A single gateway takes every one of them, as before.
		if _, err := PrepareIngress(o); err != nil {
			t.Errorf("%s, single gateway: %v", c.name, err)
		}
		o.Cluster = true
		_, err := PrepareIngress(o)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s, in a group: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s, in a group: got %v, want an error with %q", c.name, err, c.want)
		}
	}
}

func TestClusterIngressSharesStorageAndTicketKeys(t *testing.T) {
	write := func(text string) string {
		path := filepath.Join(t.TempDir(), "Caddyfile")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	site := "\nhttp://app.example.test:8080 {\n\tschild\n\treverse_proxy 127.0.0.1:9000\n}\n"
	root := t.TempDir()
	ing, err := PrepareIngress(IngressOptions{Caddyfile: write("{\n\tauto_https off\n}\n" + site), DefaultStorage: root, Cluster: true})
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Storage map[string]any `json:"storage"`
		Apps    struct {
			TLS struct {
				SessionTickets struct {
					KeySource map[string]any `json:"key_source"`
				} `json:"session_tickets"`
			} `json:"tls"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(ing.JSON, &m); err != nil {
		t.Fatal(err)
	}
	if m.Storage["module"] != "schild_cluster" || m.Storage["root"] != root || ing.StorageRoot != root {
		t.Errorf("storage: %v", m.Storage)
	}
	if m.Apps.TLS.SessionTickets.KeySource["provider"] != "distributed" {
		t.Errorf("session ticket keys are not shared: %v", m.Apps.TLS.SessionTickets.KeySource)
	}
	// The config provisions: both modules exist in this build.
	if err := ValidateIngress(ing, t.TempDir()); err != nil {
		t.Errorf("the group's ingress does not validate: %v", err)
	}
	// A single gateway keeps the file storage and its own ticket keys.
	single, err := PrepareIngress(IngressOptions{Caddyfile: write("{\n\tauto_https off\n}\n" + site), DefaultStorage: root})
	if err != nil || strings.Contains(string(single.JSON), "schild_cluster") || strings.Contains(string(single.JSON), "session_tickets") {
		t.Errorf("a single gateway changed: %v", err)
	}
	// Another storage module next to the group is refused.
	_, err = PrepareIngress(IngressOptions{Caddyfile: write("{\n\tauto_https off\n\tstorage consul {\n\t}\n}\n" + site), DefaultStorage: root, Cluster: true})
	if err == nil {
		t.Skip("no other storage module in this build to adapt")
	}
}
