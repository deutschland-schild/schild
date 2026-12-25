package impl

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/caddymodule"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/caddymodule" // the directive schild
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

func host(name string) func() (string, error) {
	return func() (string, error) { return name, nil }
}

// TestInitWritesAValidConfig: the file `schild init` writes loads with the
// loader of `schild run`, passes the preflight and serves the application on
// loopback, with the defaults of everything else.
func TestInitWritesAValidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "schild", "Caddyfile")
	var out bytes.Buffer
	if err := writeProxyConfig(&out, path, "http://127.0.0.1:3000", "", false, host("Web-1.example.net")); err != nil {
		t.Fatal(err)
	}
	cfg, err := caddy_config.LoadSettings(path)
	if err != nil {
		t.Fatalf("schild run would not load the file: %v", err)
	}
	if err := preflight.Gateway().Err(); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if cfg.NodeName != "web-1" || cfg.Profile != gateway_settings.ProfileProduction {
		t.Fatalf("settings: %+v", cfg)
	}
	ing, err := caddy_config.CheckCaddyfile(path, t.TempDir(), nil)
	if err != nil || len(ing.Check.Sites) != 1 || !strings.Contains(string(ing.JSON), `"dial":"127.0.0.1:3000"`) || !strings.Contains(string(ing.JSON), `"listen":["127.0.0.1:8080"]`) {
		t.Fatalf("the website: %v %+v", err, ing)
	}
	if l, err := new(dashboard.DashboardServiceFactory).ReadListener(path); err != nil || l.Address != "127.0.0.1:8788" || !listenaddr.Loopback(l.Address) {
		t.Fatalf("dashboard not on loopback: %q (%v)", l.Address, err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, want 0644 (%v)", fi.Mode().Perm(), err)
	}
	if di, err := os.Stat(filepath.Dir(path)); err != nil || di.Mode().Perm()&0o022 != 0 {
		t.Fatalf("directory writable by others: %v (%v)", di.Mode().Perm(), err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "wrote "+path) {
		t.Fatalf("output:\n%s", out.String())
	}
	for i, want := range []string{"schild run --config " + path, "http://127.0.0.1:8788", "schild dashboard setup-code", "schild check install"} {
		if !strings.Contains(lines[i+1], want) {
			t.Errorf("next step %d %q lacks %q", i+1, lines[i+1], want)
		}
	}
}

// TestInitKeepsAnExistingFile: without -force nothing is overwritten, with
// it the file is replaced.
func TestInitKeepsAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(path, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := writeProxyConfig(&out, path, defaultUpstream, "gw", false, host("x"))
	if err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("existing file: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "mine\n" || out.Len() != 0 {
		t.Fatalf("file touched or output written: %q %q", b, out.String())
	}
	if err := writeProxyConfig(&out, path, defaultUpstream, "gw", true, host("x")); err != nil {
		t.Fatal(err)
	}
	cfg, err := caddy_config.LoadSettings(path)
	if err != nil || cfg.NodeName != "gw" {
		t.Fatalf("after -force: %v %+v", err, cfg)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode after -force: %v", fi.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".Caddyfile.*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// TestInitDoesNotFollowADanglingLink: a symlink at the path counts as an
// existing file, so init never writes through it.
func TestInitDoesNotFollowADanglingLink(t *testing.T) {
	dir := t.TempDir()
	path, target := filepath.Join(dir, "Caddyfile"), filepath.Join(dir, "elsewhere")
	if err := os.Symlink(target, path); err != nil {
		t.Skip(err)
	}
	if err := writeProxyConfig(&bytes.Buffer{}, path, defaultUpstream, "gw", false, host("x")); err == nil {
		t.Fatal("wrote through a symlink")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link target created: %v", err)
	}
}

// TestInitRefusesBadInput: nothing is written when the values would not
// give a valid Caddyfile.
func TestInitRefusesBadInput(t *testing.T) {
	for name, c := range map[string]struct{ upstream, node string }{
		"no scheme":       {"127.0.0.1:3000", "gw"},
		"other scheme":    {"ftp://app", "gw"},
		"more in the url": {"http://app\"\n}", "gw"},
		"a path":          {"http://app/x", "gw"},
		"upper case node": {defaultUpstream, "Web"},
		"more in node":    {defaultUpstream, "gw\nprofile test"},
		"long node":       {defaultUpstream, strings.Repeat("a", 64)},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "Caddyfile")
			if err := writeProxyConfig(&bytes.Buffer{}, path, c.upstream, c.node, false, host("x")); err == nil {
				t.Fatal("accepted")
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("file written: %v", err)
			}
		})
	}
}

func TestInitDefaults(t *testing.T) {
	for in, want := range map[string]string{"web-1": "web-1", "Web-1.example.net": "web-1", "my_host": "schild-1", "": "schild-1", "-x": "schild-1"} {
		if got := defaultNodeName(host(in)); got != want {
			t.Errorf("node name of host %q: %q, want %q", in, got, want)
		}
	}
	if got := defaultNodeName(func() (string, error) { return "", errors.New("no name") }); got != "schild-1" {
		t.Errorf("without a host name: %q", got)
	}
}

// A name that a Caddyfile could read as something else is still a valid one.
func TestInitNodeNameStaysText(t *testing.T) {
	for _, name := range []string{"845393217012", "0x1f", "1e5", "on", "off", "true", "null", "dashboard", "1-2"} {
		text, err := proxyConfig("/etc/schild/Caddyfile", "http://127.0.0.1:3000", name)
		if err != nil {
			t.Errorf("init with node name %q: %v", name, err)
			continue
		}
		if settings, err := caddy_config.ParseSettings("Caddyfile", text); err != nil || settings.NodeName != name {
			t.Errorf("node name %q is read as %q, %v", name, settings.NodeName, err)
		}
		operators := filepath.Join(t.TempDir(), "Caddyfile")
		if err := os.WriteFile(operators, []byte(swapCaddyfileDone), 0o600); err != nil {
			t.Fatal(err)
		}
		if text, err = takeoverConfig("/etc/schild/Caddyfile", operators, name, true); err != nil {
			t.Errorf("init --caddyfile with node name %q: %v", name, err)
			continue
		}
		if settings, err := caddy_config.ParseSettings("Caddyfile", text); err != nil || settings.NodeName != name {
			t.Errorf("init --caddyfile: node name %q is read as %q, %v", name, settings.NodeName, err)
		}
	}
}
