package impl

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
	_ "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/caddymodule"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

const (
	swapCaddyfileBare = "a.example.de {\n\treverse_proxy 127.0.0.1:3000\n}\n\nb.example.de {\n\treverse_proxy 127.0.0.1:3001\n}\n\nstatic.example.de {\n\troot * /srv/static\n\tfile_server\n}\n"
	swapCaddyfileDone = "(schild) {\n\tschild\n}\n\na.example.de {\n\timport schild\n\treverse_proxy 127.0.0.1:3000\n}\n"
)

// swapInput writes a Caddyfile and returns the inputs of
// `schild init -caddyfile` for it, with no storage candidates.
func swapInput(t *testing.T, caddyfile string) caddyTakeover {
	t.Helper()
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cf, []byte(caddyfile), 0o644); err != nil {
		t.Fatal(err)
	}
	return caddyTakeover{Path: filepath.Join(dir, "etc", "Caddyfile"), Caddyfile: cf, Hostname: host("Web-1.example.net"), Candidates: []string{}}
}

// TestInitFlagConflict: the Caddy swap and the proxy behind a web server
// are two setups; their flags do not mix.
func TestInitFlagConflict(t *testing.T) {
	for name, c := range map[string]struct {
		set  []string
		want string
	}{
		"swap":              {[]string{"caddyfile", "caddy-storage", "config", "force", "node-name"}, ""},
		"proxy":             {[]string{"upstream", "config"}, ""},
		"neither":           {nil, ""},
		"both":              {[]string{"caddyfile", "upstream"}, "exclude each other"},
		"storage, no caddy": {[]string{"caddy-storage"}, "needs --caddyfile"},
	} {
		set := map[string]bool{}
		for _, f := range c.set {
			set[f] = true
		}
		err := flagConflict(set)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// TestInitCaddyWritesAValidConfig: the file loads with the loader of
// `schild run`, with the websites of the operator, the production
// profile and the dashboard on loopback; the Caddyfile of the operator is not touched.
func TestInitCaddyWritesAValidConfig(t *testing.T) {
	o := swapInput(t, swapCaddyfileBare)
	var out bytes.Buffer
	if err := takeOverCaddy(&out, o); err != nil {
		t.Fatal(err)
	}
	cfg, err := caddy_config.LoadSettings(o.Path)
	if err != nil {
		t.Fatalf("schild run would not load the file: %v", err)
	}
	if err := preflight.Gateway().Err(); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if cfg.Profile != gateway_settings.ProfileProduction || cfg.NodeName != "web-1" {
		t.Fatalf("settings: %+v", cfg)
	}
	if adapted, _, err := caddy_config.ReadCaddyfile(o.Path); err != nil || !strings.Contains(string(adapted), "b.example.de") {
		t.Fatalf("the file does not have the websites: %v", err)
	}
	if l, err := new(dashboard.DashboardServiceFactory).ReadListener(o.Path); err != nil || !listenaddr.Loopback(l.Address) {
		t.Fatalf("dashboard not on loopback: %q (%v)", l.Address, err)
	}
	if fi, err := os.Stat(o.Path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode: %v (%v)", fi.Mode().Perm(), err)
	}
	if b, _ := os.ReadFile(o.Caddyfile); string(b) != swapCaddyfileBare {
		t.Fatal("init changed the Caddyfile")
	}
}

// TestInitCaddyOutput: every site with its state, the exact lines to add
// for the sites that reach a backend, the swap and the way back.
func TestInitCaddyOutput(t *testing.T) {
	o := swapInput(t, swapCaddyfileBare)
	var out bytes.Buffer
	if err := takeOverCaddy(&out, o); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"wrote " + o.Path + " (Caddyfile " + o.Caddyfile + ", node_name web-1)",
		"site      a.example.de: WITHOUT schild: reverse_proxy 127.0.0.1:3000",
		"site      b.example.de: WITHOUT schild: reverse_proxy 127.0.0.1:3001",
		"site      static.example.de: files without schild",
		"add to " + o.Caddyfile + " (schild never edits your Caddyfile)",
		"        (schild) {\n        \tschild\n        }\n",
		"        import schild\n      - a.example.de\n      - b.example.de\n      - static.example.de (serves files only: optional)\n",
		"result: REFUSE (Caddyfile)",
		"No Caddy storage found",
		"1. Caddyfile:    add the lines above to " + o.Caddyfile,
		"2. check:        sudo -u schild schild ingress validate --config " + o.Path,
		"3. swap:         sudo systemctl disable --now caddy && sudo systemctl enable --now schild",
		"5. setup code:   sudo schild dashboard setup-code --config " + o.Path,
		"way back: put a \"#\" in front of the line \"schild\" in the (schild) snippet",
		"sudo systemctl disable --now schild && sudo systemctl enable --now caddy",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(got, "cp -a") {
		t.Errorf("copy commands without a storage:\n%s", got)
	}

	// A Caddyfile that is ready: PASS, nothing to add, and the snippet is
	// not offered again when only one site lacks the import.
	o = swapInput(t, swapCaddyfileDone)
	out.Reset()
	if err := takeOverCaddy(&out, o); err != nil {
		t.Fatal(err)
	}
	got = out.String()
	if !strings.Contains(got, "site      a.example.de: schild") || !strings.Contains(got, "result: PASS (Caddyfile)") ||
		strings.Contains(got, "add to ") || strings.Contains(got, "Caddyfile:    add") || !strings.Contains(got, "1. check:") {
		t.Errorf("ready Caddyfile:\n%s", got)
	}
	o = swapInput(t, swapCaddyfileDone+"\nb.example.de {\n\treverse_proxy 127.0.0.1:3001\n}\n")
	out.Reset()
	if err := takeOverCaddy(&out, o); err != nil {
		t.Fatal(err)
	}
	got = out.String()
	if strings.Contains(got, "(schild) {") || !strings.Contains(got, "      - b.example.de\n") || strings.Contains(got, "      - a.example.de") {
		t.Errorf("one site left:\n%s", got)
	}
}

// TestInitCaddyStorage: the flag wins, then the storage option of the
// Caddyfile, then the first usual place that exists; the copy commands
// name the source that was taken.
func TestInitCaddyStorage(t *testing.T) {
	base := t.TempDir()
	first, second, flagDir := filepath.Join(base, "pkg"), filepath.Join(base, "image"), filepath.Join(base, "my storage")
	for _, d := range []string{second, flagDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(caddyfile string, change func(*caddyTakeover)) string {
		t.Helper()
		o := swapInput(t, caddyfile)
		o.Candidates = []string{first, second}
		change(&o)
		var out bytes.Buffer
		if err := takeOverCaddy(&out, o); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	// first does not exist: the second candidate is taken and named.
	got := run(swapCaddyfileDone, func(*caddyTakeover) {})
	for _, want := range []string{
		"Caddy's storage: " + second + " (found)",
		"    sudo mkdir -p /var/lib/schild/caddy\n    sudo cp -a " + second + "/. /var/lib/schild/caddy/\n    sudo chown -R schild:schild /var/lib/schild/caddy\n",
		"1. certificates: run the copy commands above",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("detected storage: output lacks %q\n%s", want, got)
		}
	}
	// Both exist: the first wins.
	if err := os.Mkdir(first, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := run(swapCaddyfileDone, func(*caddyTakeover) {}); !strings.Contains(got, "Caddy's storage: "+first+" (found)") {
		t.Errorf("order of the candidates:\n%s", got)
	}
	// The storage option of the Caddyfile wins over the usual places.
	own := "{\n\tstorage file_system /srv/caddy-storage\n}\n" + swapCaddyfileDone
	if got := run(own, func(*caddyTakeover) {}); !strings.Contains(got, "Caddy's storage: /srv/caddy-storage (the storage option of the Caddyfile)") {
		t.Errorf("storage of the Caddyfile:\n%s", got)
	}
	// The flag wins over both; a name with a space is quoted for the shell.
	got = run(own, func(o *caddyTakeover) { o.Storage = flagDir })
	if !strings.Contains(got, "Caddy's storage: "+flagDir+" (--caddy-storage)") || !strings.Contains(got, "sudo cp -a '"+flagDir+"/.' /srv/caddy-storage/") {
		t.Errorf("--caddy-storage:\n%s", got)
	}
}

// TestInitCaddyRefuses: without a usable Caddyfile, storage or name nothing
// is written; an existing file is kept.
func TestInitCaddyRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		caddyfile string
		change    func(*caddyTakeover)
		want      string
	}{
		"missing Caddyfile":   {swapCaddyfileDone, func(o *caddyTakeover) { o.Caddyfile += ".nope" }, "no such file"},
		"broken Caddyfile":    {"a.example.de {\n\tno_such_directive\n}\n", func(*caddyTakeover) {}, "no_such_directive"},
		"storage not a dir":   {swapCaddyfileDone, func(o *caddyTakeover) { o.Storage = o.Caddyfile }, "not a directory"},
		"storage missing":     {swapCaddyfileDone, func(o *caddyTakeover) { o.Storage = o.Caddyfile + ".d" }, "not a directory"},
		"upper case node":     {swapCaddyfileDone, func(o *caddyTakeover) { o.NodeName = "Web" }, "-node-name"},
		"more in node":        {swapCaddyfileDone, func(o *caddyTakeover) { o.NodeName = "gw\nprofile test" }, "-node-name"},
		"more in the file":    {swapCaddyfileDone, func(o *caddyTakeover) { o.Caddyfile += "\"\n#" }, ""},
		"newline in the file": {swapCaddyfileDone, func(o *caddyTakeover) { o.Caddyfile += "\nx" }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			o := swapInput(t, c.caddyfile)
			c.change(&o)
			var out bytes.Buffer
			err := takeOverCaddy(&out, o)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if _, statErr := os.Stat(o.Path); statErr == nil || out.Len() != 0 {
				t.Fatalf("file written or output printed: %q", out.String())
			}
		})
	}

	o := swapInput(t, swapCaddyfileDone)
	o.Path, o.Force = o.Caddyfile, true
	if err := takeOverCaddy(io.Discard, o); err == nil || !strings.Contains(err.Error(), "is the file schild init writes") {
		t.Fatalf("the file it writes: %v", err)
	}
	if b, _ := os.ReadFile(o.Caddyfile); string(b) != swapCaddyfileDone {
		t.Fatalf("the Caddyfile of the operator is changed: %q", b)
	}

	o = swapInput(t, swapCaddyfileDone)
	if err := os.MkdirAll(filepath.Dir(o.Path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.Path, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := takeOverCaddy(&out, o); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("existing file: %v", err)
	}
	if b, _ := os.ReadFile(o.Path); string(b) != "mine\n" || out.Len() != 0 {
		t.Fatalf("file touched or output written: %q %q", b, out.String())
	}
	o.Force = true
	if err := takeOverCaddy(&out, o); err != nil {
		t.Fatal(err)
	}
	if cfg, err := caddy_config.LoadSettings(o.Path); err != nil || cfg.NodeName != "web-1" {
		t.Fatalf("after -force: %v", err)
	}
}

// TestCaddyQuickstart keeps deploy/quickstart/caddy/Caddyfile loadable around the Caddyfile of
// an operator, and its compose file on the storage of `schild init --caddyfile`.
func TestCaddyQuickstart(t *testing.T) {
	b, err := os.ReadFile("../../../../deploy/quickstart/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cf, p := filepath.Join(dir, "own"), filepath.Join(dir, "Caddyfile")
	if !strings.Contains(string(b), "\nimport /etc/caddy/Caddyfile\n") {
		t.Fatal("the quickstart does not import the Caddyfile that compose.yaml mounts")
	}
	for path, text := range map[string]string{cf: swapCaddyfileDone, p: strings.Replace(string(b), "/etc/caddy/Caddyfile", cf, 1)} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := caddy_config.LoadSettings(p); err != nil {
		t.Fatal(err)
	}
	ing, err := caddy_config.CheckCaddyfile(p, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ing.Check.Sites) != 1 {
		t.Fatalf("quickstart check: %+v", ing.Check)
	}
	c, err := os.ReadFile("../../../../deploy/quickstart/caddy/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\"127.0.0.1:8788:8788\"", "read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "schild-data:/var/lib/schild", "/to/caddy"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("quickstart compose file lacks %q", want)
		}
	}
}

// TestInitCaddyLogDirectories: init names the directories of the log files to hand over.
func TestInitCaddyLogDirectories(t *testing.T) {
	logs := filepath.Join(t.TempDir(), "log", "caddy")
	caddyfile := "(schild) {\n\tschild\n}\nhttp://shop.example.de:18080 {\n\timport schild\n\tlog {\n\t\toutput file " + filepath.Join(logs, "new", "a.log") + "\n\t}\n\treverse_proxy 127.0.0.1:9\n}\n"
	o := swapInput(t, caddyfile)
	var b bytes.Buffer
	if err := takeOverCaddy(&b, o); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(logs, "new")
	for _, want := range []string{"sudo chown -R schild " + dir, "ReadWritePaths=" + dir, "and give the log files back: sudo chown -R caddy " + dir} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("init output lacks %q\n%s", want, b.String())
		}
	}
}
