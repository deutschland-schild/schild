package gateway_settings

import (
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
)

func TestDefaults(t *testing.T) {
	var s GatewaySettings
	s.SetDefaults()
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	if s.Profile != ProfileProduction || s.Mode() != config.ModeAutoblock || s.DataDir != "/var/lib/schild" || s.HealthListen != "" {
		t.Errorf("%+v", s)
	}
}

func TestNodeNameOf(t *testing.T) {
	for in, want := range map[string]string{"web-1": "web-1", "Web-1.example.net": "web-1", "my_host": "schild-1", "": "schild-1", "-x": "schild-1", "845393217012": "845393217012"} {
		if got := NodeNameOf(in); got != want {
			t.Errorf("node name of host %q: %q, want %q", in, got, want)
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	for want, s := range map[string]GatewaySettings{
		"profile":       {Profile: "staging"},
		"node_name":     {NodeName: "Web"},
		"health_listen": {HealthListen: "8081"},
	} {
		s.SetDefaults()
		if err := s.Check(); err == nil || !strings.Contains(err.Error(), want+": ") {
			t.Errorf("%s: %v", want, err)
		}
	}
	if s := (GatewaySettings{NodeName: strings.Repeat("a", 64), Profile: "test", DataDir: "/x"}); s.Check() == nil {
		t.Error("a node name of 64 characters is accepted")
	}
}

func TestTheProfileTestOnlyObserves(t *testing.T) {
	if s := (GatewaySettings{Profile: ProfileTest}); s.Mode() != config.ModeObserve {
		t.Errorf("mode %q", s.Mode())
	}
}

func TestDataDirectory(t *testing.T) {
	s := GatewaySettings{DataDir: "/a"}
	if got := s.DataDirectory(""); got != "/a" {
		t.Errorf("of the settings: %q", got)
	}
	t.Setenv("SCHILD_DATA_DIR", "/b")
	if got := s.DataDirectory(""); got != "/b" {
		t.Errorf("of the environment: %q", got)
	}
	if got := s.DataDirectory("/c"); got != "/c" {
		t.Errorf("of the flag: %q", got)
	}
}

func TestChangedKeys(t *testing.T) {
	a, b := GatewaySettings{NodeName: "a", DataDir: "/a"}, GatewaySettings{NodeName: "b", DataDir: "/b", HealthListen: ":1", Profile: ProfileTest}
	if got := a.ChangedKeys(&b); !slices.Equal(got, []string{"health_listen", "node_name", "profile"}) {
		t.Errorf("%v", got)
	}
	if got := a.ChangedKeys(&a); got != nil {
		t.Errorf("the same settings: %v", got)
	}
}
