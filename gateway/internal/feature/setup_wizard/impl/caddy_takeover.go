package impl

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/contract/preflight"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_settings"
)

// `schild init --caddyfile` (FEAT-01): schild runs as the admin's Caddy (it
// is a Caddy distribution with the WAF module). init writes a Caddyfile that imports the
// admin's, and prints what the admin still has to do. It never edits the admin's Caddyfile and
// copies no certificates itself.

// takeoverStorage is where schild keeps the certificates when the Caddyfile has no storage
// option: below the data directory, the only one schild.service may write to.
const takeoverStorage = "/var/lib/schild/caddy"

const takeoverHead = `# Caddyfile of the Schild Gateway, written by "schild init --caddyfile".
# schild is Caddy with the WAF module built in: it serves the sites of your
# own Caddyfile, which this file imports, and listens where that says (usually
# ports 80 and 443). Every site that reaches a backend needs the line
# "import schild" there; schild refuses to start otherwise.
# Check both files with: schild ingress validate
#
# Changes take effect with: schild reload
# All settings: https://deutschland-schild.de/doku
`

// takeoverOptions is for a Caddyfile without global options.
const takeoverOptions = `{
	schild {
		# The name of this gateway in the dashboard and in the logs
		# (lowercase letters, digits and "-").
		node_name %s

		# Every rule repository has its own switch: off, detect (record only)
		# or block. By default the OWASP CRS and your own rules block, CrowdSec
		# rules only detect. For a careful start with a sensitive application,
		# switch the CRS to detect in the dashboard ("Regeln") for a few days,
		# then to block. What you set here is fixed, the dashboard shows it.

		# data_dir /var/lib/schild     # events, settings, metrics
	}
}
`

// takeoverOptionsThere is for one that has them: Caddy takes one block only.
const takeoverOptionsThere = `#
# The settings of schild stand in the global options of your own Caddyfile, in
# a block "schild { ... }": Caddy takes one block of global options only.
`

const takeoverImport = `
import %q
`

// caddyStorageCandidates are the places Caddy keeps its storage by default,
// in the order init looks for them.
var caddyStorageCandidates = []struct{ dir, what string }{
	{"/var/lib/caddy/.local/share/caddy", "the Caddy package (apt, dnf)"},
	{"/data/caddy", "the official caddy image"},
	{"/root/.local/share/caddy", "a Caddy started by root"},
}

// caddyTakeover are the inputs of `schild init --caddyfile`.
type caddyTakeover struct {
	Path      string // the Caddyfile to write
	Caddyfile string // the admin's Caddyfile
	Storage   string // --caddy-storage ("" = detect)
	NodeName  string
	Force     bool
	Hostname  func() (string, error)
	// Candidates replaces caddyStorageCandidates in tests.
	Candidates []string
}

// takeoverConfig renders the starter config for a Caddyfile and validates its settings.
// withOptions is false when that Caddyfile has global options of its own.
func takeoverConfig(path, caddyfile, nodeName string, withOptions bool) ([]byte, error) {
	if err := checkNodeName(nodeName); err != nil {
		return nil, err
	}
	if path == caddyfile {
		return nil, fmt.Errorf("--caddyfile %s is the file schild init writes: schild runs it as it is", caddyfile)
	}
	if strings.ContainsAny(caddyfile, "\"\\\n\r*?[]{}") {
		return nil, fmt.Errorf("--caddyfile %q: not a usable file name", caddyfile)
	}
	text := []byte(takeoverHead)
	if withOptions {
		text = fmt.Appendf(text, takeoverOptions, nodeName)
	} else {
		text = append(text, takeoverOptionsThere...)
	}
	text = fmt.Appendf(text, takeoverImport, caddyfile)
	if _, err := caddy_config.ParseSettings(path, text); err != nil {
		return nil, fmt.Errorf("the starter config would not be valid: %w", err)
	}
	return text, preflight.Gateway().Err()
}

// caddyStorage finds Caddy's storage: the flag, else the storage option of
// the Caddyfile, else the first usual place that exists. what says where the
// answer comes from; dir is "" when nothing was found.
func caddyStorage(o caddyTakeover, adapted []byte) (dir, what string, err error) {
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
	if root := caddy_config.FileStorageRoot(adapted); root != "" {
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

func takeOverCaddy(w io.Writer, o caddyTakeover) error {
	caddyfile, err := filepath.Abs(o.Caddyfile)
	if err != nil {
		return fmt.Errorf("init: --caddyfile %s: %w", o.Caddyfile, err)
	}
	nodeName := cmp.Or(o.NodeName, defaultNodeName(o.Hostname))
	// A Caddyfile that is missing or does not adapt gives no usable config:
	// nothing is written. Sites without `import schild` are the normal case
	// here and are reported after the file is written.
	adapted, _, err := caddy_config.ReadCaddyfile(caddyfile)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	hasOptions, err := caddy_config.HasGlobalOptions(caddyfile)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	b, err := takeoverConfig(o.Path, caddyfile, nodeName, !hasOptions)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	settings, err := caddy_config.ParseSettings(o.Path, b)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	loaded, err := caddymodule.LoadModules(caddymodule.WithAllModules(nil)) // the settings change no site
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	checked, checkErr := caddy_config.ConfigFor{Caddyfile: o.Path, DataDir: settings.DataDirectory(""), Loaded: loaded}.CheckCaddyfile(b, nil)
	ing := checked.Ingress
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
	if o.Path != gateway_settings.DefaultConfigPath {
		withConfig = " --config " + o.Path
	}

	fmt.Fprintf(w, "wrote %s (Caddyfile %s, node_name %s)\n\n", o.Path, caddyfile, settings.NodeName)
	caddy_config.PrintCaddyfileCheck(w, caddyfile, ing, checkErr)
	fmt.Fprintln(w)

	own := caddy_config.FileStorageRoot(adapted) // the storage option names it, and schild uses it too
	copies := storage != "" && storage != own
	printCertificates(w, storage, what, own)
	logDirs := logDirs(adapted)
	printNotes(w, adapted, logDirs)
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
	if hasOptions && o.NodeName != "" && o.NodeName != settings.NodeName {
		step("name:         add schild { node_name %s } to the global options of %s", o.NodeName, caddyfile)
	}
	switch {
	case copies:
		step("certificates: run the copy commands above")
	case storage != "":
		step("certificates: hand the storage over as said above")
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
	if own != "" && storage == own {
		fmt.Fprintf(w, "and the certificates: sudo chown -R caddy:caddy %s\n", command_line.ShellQuote(storage))
	}
	return nil
}

// printCertificates says where the certificates are, and how schild gets them. storage is what
// caddyStorage found, own the storage the Caddyfile names.
func printCertificates(w io.Writer, storage, what, own string) {
	target := cmp.Or(own, takeoverStorage)
	fmt.Fprintln(w, "certificates")
	switch {
	case storage == "":
		fmt.Fprintf(w, "  No Caddy storage found. Name it with --caddy-storage DIR, or schild starts with an\n  empty storage in %s and obtains new certificates.\n", target)
	case storage != own:
		fmt.Fprintf(w, "  Caddy's storage: %s (%s)\n", storage, what)
		fmt.Fprintf(w, "  schild works on a copy in %s: nothing is issued again, and Caddy's own\n  storage stays as it is for the way back. Copy it (\"schild\" is the user of schild.service):\n", target)
		for _, c := range copyStorageCommands(storage, target) {
			fmt.Fprintf(w, "    %s\n", c)
		}
	default:
		fmt.Fprintf(w, "  Caddy's storage: %s (%s)\n", storage, what)
		fmt.Fprintf(w, "  schild uses it as well: nothing is issued again. schild runs as the user schild, so hand it over: sudo chown -R schild:schild %s\n", command_line.ShellQuote(storage))
		fmt.Fprintf(w, "  and let schild.service write there: add a drop-in (sudo systemctl edit schild) with the two lines [Service] and ReadWritePaths=%s\n", storage)
	}
}

// printNotes names what the user schild needs besides the certificates.
func printNotes(w io.Writer, adapted []byte, logDirs []string) {
	for _, d := range logDirs {
		fmt.Fprintf(w, "  note      the Caddyfile writes log files to %s. schild runs as the user schild, so hand the directory over: sudo chown -R schild %s\n", d, d)
		if d != "/var/log/caddy" {
			fmt.Fprintf(w, "            schild.service lets schild write to /var/lib/schild and /var/log/caddy only: add a drop-in (sudo systemctl edit schild) with the two lines [Service] and ReadWritePaths=%s; the check below refuses until it is there\n", d)
		}
	}
	if socks := caddy_config.UnixSockets(adapted); len(socks) > 0 {
		fmt.Fprintf(w, "  note      the Caddyfile reaches backends through unix sockets (%s): the user schild needs the group your caddy user has for them, e.g. sudo usermod -aG www-data schild\n", strings.Join(socks, ", "))
	}
	if caddy_config.HTTP3Open(adapted) {
		fmt.Fprintln(w, "  note      HTTP/3 is on in this Caddyfile. It ignores the read_body timeout; keep port 443/udp closed or add `servers { protocols h1 h2 }` to the global options")
	}
}

// logDirs are the directories of the log files the Caddyfile writes.
func logDirs(adapted []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range caddy_config.LogFiles(adapted) {
		if d := filepath.Dir(f); !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// copyStorageCommands are the commands that copy Caddy's storage to
// target. "/." copies the content, so a second run refreshes the
// copy instead of nesting it.
func copyStorageCommands(from, target string) []string {
	return []string{
		"sudo mkdir -p " + command_line.ShellQuote(target),
		"sudo cp -a " + command_line.ShellQuote(strings.TrimRight(from, "/")+"/.") + " " + command_line.ShellQuote(target) + "/",
		"sudo chown -R schild:schild " + command_line.ShellQuote(target),
	}
}
