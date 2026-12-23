package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/operator_caddyfile"
)

// `schild init --caddyfile` (FEAT-01): schild runs as the admin's Caddy (it
// is a Caddy distribution with the WAF module). It loads the admin's Caddyfile and works on a copy of Caddy's
// certificate storage. init writes schild.yaml and prints what the admin
// still has to do; it never edits the Caddyfile and copies nothing itself.

// caddySwapStorage is ingress.storage of the starter config: below
// storage.path, the only directory schild.service may write to.
const caddySwapStorage = "/var/lib/schild/caddy"

// caddySwapConfig is the file `schild init --caddyfile` writes.
const caddySwapConfig = `# schild.yaml of the Schild Gateway, written by "schild init --caddyfile".
# schild is Caddy with the WAF module built in: it loads your Caddyfile, listens where the
# Caddyfile says (usually ports 80 and 443) and passes requests on as the
# Caddyfile says. Check both files with: schild ingress validate
#
# Changes to this file or the Caddyfile take effect after a restart of schild.
# All keys: https://deutschland-schild.de/doku
config_version: 0

# Every rule repository has its own switch: off, detect (record only) or
# block. By default the OWASP CRS and your own rules block, CrowdSec rules
# only detect. For a careful start with a sensitive application, let the
# CRS only detect for a few days and switch it to block in the dashboard:
#
# rules:
#   crs:
#     state: detect

# The name of this gateway in the dashboard and in the logs
# (lowercase letters, digits and "-"). In quotes, so that a name of
# digits or a word such as "on" stays a text.
node_name: %q

ingress:
  # Your Caddyfile. Every site that reaches a backend needs the line
  # "import schild"; schild refuses to start otherwise.
  caddyfile: %q
  # Certificates and the ACME account. schild works on a copy of Caddy's
  # storage: nothing is issued again, and Caddy's own storage stays as it is
  # for the way back.
  storage: %q

# The server check: schild shows the reports of "schild check" under "Server"
# in the dashboard. The check runs on the host and reads only; set it up
# once with: sudo schild check install   (docs: "Server-Check einrichten")
host_check: {}

# Defaults you may want to change (remove the "#" of a whole block):
#
# ingress:
#   unprotected_sites: []        # sites that may reach a backend without schild
#   trusted_proxies: []          # only with a CDN or load balancer in front
#
# listen:
#   dashboard: "127.0.0.1:8788"  # this server only; reach it with ssh -L
#
# dashboard:
#   allowed_hosts: []            # further host names of the dashboard
#
# storage:
#   path: /var/lib/schild        # events, settings, metrics
`

// caddyStorageCandidates are the places Caddy keeps its storage by default,
// in the order init looks for them.
var caddyStorageCandidates = []struct{ dir, what string }{
	{"/var/lib/caddy/.local/share/caddy", "the Caddy package (apt, dnf)"},
	{"/data/caddy", "the official caddy image"},
	{"/root/.local/share/caddy", "a Caddy started by root"},
}

// caddyInit are the inputs of `schild init --caddyfile`.
type caddyInit struct {
	Path      string // schild.yaml to write
	Caddyfile string // the admin's Caddyfile
	Storage   string // --caddy-storage ("" = detect)
	NodeName  string
	Force     bool
	Hostname  func() (string, error)
	// Candidates replaces caddyStorageCandidates in tests.
	Candidates []string
}

// caddySwapYAML renders the starter config for a Caddyfile and validates it
// with the checks of `schild preflight`.
func caddySwapYAML(caddyfile, nodeName string) ([]byte, *config.Site, error) {
	if !nodeNameRe.MatchString(nodeName) {
		return nil, nil, fmt.Errorf("--node-name %q: lowercase letters, digits and \"-\", at most 63 characters, not starting with \"-\"", nodeName)
	}
	b := fmt.Appendf(nil, caddySwapConfig, nodeName, caddyfile, caddySwapStorage)
	cfg, err := config.ParseSite(b)
	if err != nil {
		return nil, nil, fmt.Errorf("the starter config would not be valid: %w", err)
	}
	// The path must arrive as it was given: a name that YAML reads
	// differently (control characters) is refused instead of written.
	if cfg.Ingress.Caddyfile != caddyfile || !cfg.CaddyIngress() {
		return nil, nil, fmt.Errorf("--caddyfile %q: not a usable file name", caddyfile)
	}
	if err := config_file.CheckHostAgents(cfg, func(string) string { return "" }); err != nil {
		return nil, nil, err
	}
	if err := preflight.Site(cfg).Err(); err != nil {
		return nil, nil, err
	}
	return b, cfg, nil
}

// caddyStorage finds Caddy's storage: the flag, else the storage option of
// the Caddyfile, else the first usual place that exists. what says where the
// answer comes from; dir is "" when nothing was found.
func caddyStorage(o caddyInit, adapted []byte) (dir, what string, err error) {
	isDir := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && fi.IsDir()
	}
	if o.Storage != "" {
		abs, err := filepath.Abs(o.Storage)
		if err != nil || !isDir(abs) {
			return "", "", fmt.Errorf("--caddy-storage %s: not a directory", o.Storage)
		}
		return abs, "--caddy-storage", nil
	}
	if root := caddymodule.FileStorageRoot(adapted); root != "" {
		return root, "the storage option of the Caddyfile", nil
	}
	if o.Candidates != nil {
		for _, c := range o.Candidates {
			if isDir(c) {
				return c, "found", nil
			}
		}
		return "", "", nil
	}
	for _, c := range caddyStorageCandidates {
		if isDir(c.dir) {
			return c.dir, "found, the default of " + c.what, nil
		}
	}
	return "", "", nil
}

func runInitCaddy(w io.Writer, o caddyInit) error {
	caddyfile, err := filepath.Abs(o.Caddyfile)
	if err != nil {
		return fmt.Errorf("init: --caddyfile %s: %w", o.Caddyfile, err)
	}
	if o.NodeName == "" {
		o.NodeName = defaultNodeName(o.Hostname)
	}
	b, cfg, err := caddySwapYAML(caddyfile, o.NodeName)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	// A Caddyfile that is missing or does not adapt gives no usable config:
	// nothing is written. Sites without `import schild` are the normal case
	// here and are reported after the file is written.
	adapted, _, err := caddymodule.ReadCaddyfile(caddyfile)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	ing, checkErr := operator_caddyfile.Check(cfg, config_file.DataDir(cfg, ""))
	if ing == nil {
		return fmt.Errorf("init: %w", checkErr)
	}
	storage, what, err := caddyStorage(o, adapted)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if err := writeConfig(o.Path, b, o.Force); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	withConfig := ""
	if o.Path != config.SitePathDefault {
		withConfig = " --config " + o.Path
	}

	fmt.Fprintf(w, "wrote %s (Caddyfile %s, node_name %s)\n\n", o.Path, caddyfile, o.NodeName)
	fprintIngress(w, cfg, ing, checkErr)
	fmt.Fprintln(w)

	fmt.Fprintln(w, "certificates")
	if storage == "" {
		fmt.Fprintf(w, "  No Caddy storage found. Name it with --caddy-storage DIR, or schild starts with an\n  empty storage in %s and obtains new certificates.\n", caddySwapStorage)
	} else {
		fmt.Fprintf(w, "  Caddy's storage: %s (%s)\n", storage, what)
		fmt.Fprintf(w, "  schild works on a copy in %s: nothing is issued again, and Caddy's own\n  storage stays as it is for the way back. Copy it (\"schild\" is the user of schild.service):\n", caddySwapStorage)
		for _, c := range copyStorageCommands(storage) {
			fmt.Fprintf(w, "    %s\n", c)
		}
	}
	logDirs := logDirs(adapted)
	for _, d := range logDirs {
		fmt.Fprintf(w, "  note      the Caddyfile writes log files to %s. schild runs as the user schild, so hand the directory over: sudo chown -R schild %s\n", d, d)
		if d != "/var/log/caddy" {
			fmt.Fprintf(w, "            schild.service lets schild write to /var/lib/schild and /var/log/caddy only: add a drop-in (sudo systemctl edit schild) with the two lines [Service] and ReadWritePaths=%s; the check below refuses until it is there\n", d)
		}
	}
	if socks := caddymodule.UnixSockets(adapted); len(socks) > 0 {
		fmt.Fprintf(w, "  note      the Caddyfile reaches backends through unix sockets (%s): the user schild needs the group your caddy user has for them, e.g. sudo usermod -aG www-data schild\n", strings.Join(socks, ", "))
	}
	if caddymodule.HTTP3Open(adapted) {
		fmt.Fprintln(w, "  note      HTTP/3 is on in this Caddyfile. It ignores the read_body timeout; keep port 443/udp closed or add `servers { protocols h1 h2 }` to the global options")
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "next steps")
	n := 0
	step := func(format string, a ...any) {
		n++
		fmt.Fprintf(w, "%d. "+format+"\n", append([]any{n}, a...)...)
	}
	if checkErr != nil {
		step("Caddyfile:    add the lines above to %s", caddyfile)
	}
	if storage != "" {
		step("certificates: run the copy commands above")
	}
	step("check:        sudo -u schild schild ingress validate%s", withConfig)
	step("swap:         sudo systemctl disable --now caddy && sudo systemctl enable --now schild")
	step("dashboard:    http://127.0.0.1:8788 on this server; from your machine: ssh -N -L 8788:127.0.0.1:8788 you@this-server")
	step("setup code:   sudo schild dashboard setup-code%s", withConfig)
	step("server check (optional): sudo schild check install")
	fmt.Fprintln(w, "way back: put a \"#\" in front of the line \"schild\" in the (schild) snippet (stock Caddy does not know")
	fmt.Fprintln(w, "the directive, everything else stays), then: sudo systemctl disable --now schild && sudo systemctl enable --now caddy")
	for _, d := range logDirs {
		fmt.Fprintf(w, "and give the log files back: sudo chown -R caddy %s\n", d)
	}
	return nil
}

// logDirs are the directories of the log files the Caddyfile writes.
func logDirs(adapted []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range caddymodule.LogFiles(adapted) {
		if d := filepath.Dir(f); !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// copyStorageCommands are the commands that copy Caddy's storage to
// caddySwapStorage. "/." copies the content, so a second run refreshes the
// copy instead of nesting it.
func copyStorageCommands(from string) []string {
	return []string{
		"sudo mkdir -p " + caddySwapStorage,
		"sudo cp -a " + shellQuote(strings.TrimRight(from, "/")+"/.") + " " + caddySwapStorage + "/",
		"sudo chown -R schild:schild " + caddySwapStorage,
	}
}

var shellSafeRe = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)

// shellQuote quotes s for a POSIX shell when it needs quoting.
func shellQuote(s string) string {
	if shellSafeRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
