package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
)

// parse reads the settings as Caddy does: decode, defaults, check. The cases are YAML
// because that is easier to read.
func parse(yml string) (*ClusterConfig, error) {
	j, err := contractconfig.YAMLToJSON([]byte(yml))
	if err != nil {
		return nil, err
	}
	c := new(ClusterConfig)
	if err := caddy.StrictUnmarshalJSON(j, c); err != nil {
		return nil, err
	}
	c.SetDefaults()
	return c, c.Check()
}

func TestClusterConfig(t *testing.T) {
	cases := []struct {
		name, yaml, wantErr string
	}{
		{"absent", "{}", ""},
		{"off needs nothing", "{enabled: false}\n", ""},
		{"private address", "{enabled: true, listen: \"10.0.0.2:8790\", secret_file: /x}\n", ""},
		{"loopback", "{enabled: true, listen: \"127.0.0.1:8790\", secret_file: /x}\n", ""},
		{"shared address space (overlay networks)", "{enabled: true, listen: \"100.101.102.103:8790\", secret_file: /x}\n", ""},
		{"just past the shared address space", "{enabled: true, listen: \"100.128.0.1:8790\", secret_file: /x}\n", "no private"},
		{"no listen", "{enabled: true, secret_file: /x}\n", "cluster.listen"},
		{"no secret file", "{enabled: true, listen: \"10.0.0.2:8790\"}\n", "cluster.secret_file"},
		{"public address", "{enabled: true, listen: \"203.0.113.5:8790\", secret_file: /x}\n", "no private"},
		{"public address allowed", "{enabled: true, listen: \"203.0.113.5:8790\", allow_public_listen: true, secret_file: /x}\n", ""},
		{"every address without advertise", "{enabled: true, listen: \"0.0.0.0:8790\", allow_public_listen: true, secret_file: /x}\n", "cluster.advertise"},
		{"every address with advertise", "{enabled: true, listen: \"0.0.0.0:8790\", allow_public_listen: true, advertise: \"10.0.0.2:8790\", secret_file: /x}\n", ""},
		{"every address with a private advertise", "{enabled: true, listen: \"0.0.0.0:8790\", advertise: \"10.0.0.2:8790\", secret_file: /x}\n", ""},
		{"every IPv6 address with a private advertise", "{enabled: true, listen: \"[::]:8790\", advertise: \"[fd00::2]:8790\", secret_file: /x}\n", ""},
		{"every address with a public advertise", "{enabled: true, listen: \"0.0.0.0:8790\", advertise: \"203.0.113.5:8790\", secret_file: /x}\n", "cluster.advertise 203.0.113.5:8790 is no private"},
		{"public advertise allowed", "{enabled: true, listen: \"0.0.0.0:8790\", advertise: \"203.0.113.5:8790\", allow_public_listen: true, secret_file: /x}\n", ""},
		{"private listen, public advertise", "{enabled: true, listen: \"10.0.0.2:8790\", advertise: \"203.0.113.5:8790\", secret_file: /x}\n", "no private"},
		{"by configuration", "{enabled: true, listen: \"10.0.0.2:8790\", secret_file: /etc/schild/cluster.secret, peers: [\"10.0.0.1:8790\", \"10.0.0.2:8790\"]}\n", ""},
		{"peers without the secret", "{enabled: true, listen: \"10.0.0.2:8790\", peers: [\"10.0.0.1:8790\"]}\n", "secret_file"},
		{"peer is a host name", "{enabled: true, listen: \"10.0.0.2:8790\", secret_file: /x, peers: [\"web-1:8790\"]}\n", "cluster.peers"},
		{"peer is every address", "{enabled: true, listen: \"10.0.0.2:8790\", secret_file: /x, peers: [\"0.0.0.0:8790\"]}\n", "IP:port"},
		{"host name", "{enabled: true, listen: \"web-1:8790\", secret_file: /x}\n", "cluster.listen"},
		{"unknown key", "{enabled: true, listen: \"10.0.0.2:8790\", secret_file: /x, store: valkey}\n", "store"},
	}
	for _, c := range cases {
		s, err := parse(c.yaml)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.wantErr)
		case c.wantErr == "" && strings.Contains(c.yaml, "enabled: true") && s.Address() == "":
			t.Errorf("%s: no address", c.name)
		}
	}
}

// cluster.peers are written as a member record carries an address, so an
// IPv6 peer compares with the address of its member.
func TestClusterPeersAreCanonical(t *testing.T) {
	s, err := parse("{enabled: true, listen: \"[fd00::2]:8790\", secret_file: /x, peers: [\"[FD00:0:0::1]:8790\", \"[fd00:0:0:0:0:0:0:3]:8790\", \"10.0.0.4:8790\"]}\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"[fd00::1]:8790", "[fd00::3]:8790", "10.0.0.4:8790"}
	for i, p := range s.Peers {
		if p != want[i] {
			t.Errorf("peer %d: %q, want %q", i, p, want[i])
		}
	}
}

// Every limit holds for a group that is switched off too, and the error names the key.
func TestClusterLimits(t *testing.T) {
	peers := func(n int) string {
		list := make([]string, n)
		for i := range list {
			list[i] = fmt.Sprintf("\"10.0.0.%d:8790\"", i+1)
		}
		return "{peers: [" + strings.Join(list, ", ") + "]}"
	}
	for _, c := range []struct{ yaml, wantKey string }{
		{"{name: web-1}", ""},
		{"{name: Web_1}", "cluster.name"},
		{"{name: " + strings.Repeat("a", 63) + "}", ""},
		{"{name: " + strings.Repeat("a", 64) + "}", "cluster.name"},
		{"{listen: \"localhost:8790\"}", "cluster.listen"},
		{"{advertise: \"web-1:8790\"}", "cluster.advertise"},
		{"{secret_file: /" + strings.Repeat("a", 4095) + "}", ""},
		{"{secret_file: /" + strings.Repeat("a", 4096) + "}", "cluster.secret_file"},
		{peers(32), ""},
		{peers(33), "cluster.peers"},
		{"{peers: [\"10.0.0.1:8790\", \"10.0.0.1:8790\"]}", "cluster.peers"},
		{"{peers: [\"\"]}", "cluster.peers"},
		{"{drain: {delay_s: 0, grace_s: 1}}", ""},
		{"{drain: {delay_s: 300, grace_s: 600}}", ""},
		{"{drain: {delay_s: -1}}", "cluster.drain.delay_s"},
		{"{drain: {delay_s: 301}}", "cluster.drain.delay_s"},
		{"{drain: {grace_s: 0}}", "cluster.drain.grace_s"},
		{"{drain: {grace_s: 601}}", "cluster.drain.grace_s"},
	} {
		_, err := parse(c.yaml)
		if c.wantKey == "" && err != nil {
			t.Errorf("%.60s: %v", c.yaml, err)
		}
		if c.wantKey != "" && (err == nil || !strings.Contains(err.Error(), c.wantKey+":")) {
			t.Errorf("%.60s: got %v, want an error that names %s", c.yaml, err, c.wantKey)
		}
	}
}

func TestChangedKeys(t *testing.T) {
	const base = "{enabled: true, listen: \"10.0.0.2:8790\", secret_file: /x, peers: [\"[fd00::1]:8790\"]"
	for _, c := range []struct {
		yaml string
		want []string
	}{
		{base + "}", nil},
		{base + ", name_from_host: false, drain: {delay_s: 15, grace_s: 30}}", nil},
		{strings.Replace(base, "fd00::1", "FD00:0::1", 1) + "}", nil},
		{base + ", name: web-9, drain: {delay_s: 0}}", []string{"cluster.drain.delay_s", "cluster.name"}},
		{strings.Replace(base, "fd00::1", "fd00::2", 1) + "}", []string{"cluster.peers"}},
		{"{}", []string{"cluster.enabled", "cluster.listen", "cluster.peers", "cluster.secret_file"}},
	} {
		running, err := parse(base + "}")
		if err != nil {
			t.Fatal(err)
		}
		next, err := parse(c.yaml)
		if err != nil {
			t.Fatal(err)
		}
		if got := next.ChangedKeys(running); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.yaml, got, c.want)
		}
	}
}
