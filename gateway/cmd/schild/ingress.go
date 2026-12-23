package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/config_file"
	"github.com/deutschland-schild/schild/gateway/internal/core/operator_caddyfile"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	geo "github.com/deutschland-schild/schild/gateway/internal/feature/geo/impl"
	"github.com/deutschland-schild/schild/gateway/internal/lib/listenaddr"
)

// checkIngress is the preflight part of ingress mode (ADR-0014): the Caddyfile
// exists, adapts with the stock adapter and every site that reaches a
// backend uses the schild directive. print writes the result (schild
// preflight); otherwise only the error is returned.
func checkIngress(cfg *config.Site, dataDir string, print bool) error {
	if print {
		for _, n := range localChecks(cfg, dataDir) {
			fmt.Printf("  %s\n", n)
		}
	}
	if !cfg.CaddyIngress() {
		return nil
	}
	ing, note, err := operator_caddyfile.CheckForCommand(cfg, dataDir)
	if print {
		if note != "" {
			fmt.Printf("  NOTE      %s\n", note)
		}
		printIngress(cfg, ing, err)
	}
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	return nil
}

func printIngress(cfg *config.Site, ing *caddymodule.Ingress, err error) {
	fprintIngress(os.Stdout, cfg, ing, err)
}

// fprintIngress prints the Caddyfile check with its result line.
func fprintIngress(w io.Writer, cfg *config.Site, ing *caddymodule.Ingress, err error) {
	fprintIngressReport(w, cfg, ing, err)
	if err == nil {
		fmt.Fprintln(w, "result: PASS (Caddyfile)")
	}
}

// fprintIngressReport prints the Caddyfile check: one line per site, the
// warnings and, when sites lack the schild directive, the lines to add
// (fprintImportAdvice) and the refusal. A pass gets no result line here:
// the full check of `schild ingress validate` ends with one result line.
func fprintIngressReport(w io.Writer, cfg *config.Site, ing *caddymodule.Ingress, err error) {
	fmt.Fprintf(w, "schild ingress\n  caddyfile %s\n", cfg.Ingress.Caddyfile)
	if ing != nil {
		fmt.Fprintf(w, "  storage   %s\n", ing.StorageRoot)
		for _, s := range ing.Check.Sites {
			state := "schild"
			switch {
			case s.Schild:
			case s.Listed:
				state = "unprotected (ingress.unprotected_sites)"
			case len(s.Backends) > 0:
				state = "WITHOUT schild: " + strings.Join(s.Backends, ", ")
			case s.Files:
				state = "files without schild"
			default:
				state = "no backend"
			}
			fmt.Fprintf(w, "  site      %s: %s\n", s.Name(), state)
		}
		for _, warn := range ing.Check.Warnings {
			fmt.Fprintf(w, "  warning   %s\n", warn)
		}
		fprintLogrotate(w, ing.Check.RollDisabled)
	}
	if err != nil {
		// One line per check error (e.g. ingress.Message of each
		// rewrite_before_schild finding), else the error itself.
		if ing != nil && len(ing.Check.Errors) > 0 {
			for _, e := range ing.Check.Errors {
				fmt.Fprintf(w, "  REFUSE    %s\n", e)
			}
			fprintImportAdvice(w, cfg.Ingress.Caddyfile, ing.Check.Sites)
		} else {
			fmt.Fprintf(w, "  REFUSE    %v\n", err)
		}
		fmt.Fprintln(w, "result: REFUSE (Caddyfile); schild does not start")
	}
}

// fprintLogrotate prints the suggested logrotate rule (copytruncate) for
// every log file the Caddyfile writes with roll_disabled (ADR-0011). A
// suggestion next to the log_roll_disabled warning; it never changes the
// result.
func fprintLogrotate(w io.Writer, paths []string) {
	for _, p := range paths {
		fix := caddymodule.LogrotateSuggestion(p)
		fmt.Fprintf(w, "  suggest   logrotate rule for %s (file %s):\n", p, fix.Path)
		for _, l := range strings.Split(strings.TrimRight(fix.Content, "\n"), "\n") {
			fmt.Fprintf(w, "            %s\n", l)
		}
	}
}

var schildSnippetRe = regexp.MustCompile(`(?m)^[ \t]*\(schild\)[ \t]*\{`)

// fprintImportAdvice prints the lines a Caddyfile needs so that every site
// that reaches a backend runs schild: the snippet `(schild)` once and
// `import schild` per site. Nothing is printed when no site lacks it.
func fprintImportAdvice(w io.Writer, caddyfile string, sites []caddymodule.SiteCheck) {
	var need, optional []string
	for _, s := range sites {
		switch {
		case s.Schild || s.Listed:
		case s.Errors:
			need = append(need, s.Name()+" (its handle_errors block)")
		case len(s.Backends) > 0:
			need = append(need, s.Name())
		case s.Files:
			optional = append(optional, s.Name()+" (serves files only: optional)")
		}
	}
	if len(need) == 0 {
		return
	}
	need = append(need, optional...)
	fmt.Fprintf(w, "  add to %s (schild never edits your Caddyfile):\n", caddyfile)
	body, err := os.ReadFile(caddyfile)
	if err != nil || !schildSnippetRe.Match(body) {
		fmt.Fprintln(w, "    once, above the first site (below the global options block, if there is one):")
		fmt.Fprintln(w, "        (schild) {")
		fmt.Fprintln(w, "        \tschild")
		fmt.Fprintln(w, "        }")
	}
	fmt.Fprintln(w, "    one line in the site block of each of these sites:")
	fmt.Fprintln(w, "        import schild")
	for _, n := range need {
		fmt.Fprintf(w, "      - %s\n", n)
	}
}

// cmdIngress is `schild ingress validate`.
//
// TODO (RFC-0153): to be dropped. What schild validate and schild preflight do
// not check comes back in a setup wizard, if one is needed.
func cmdIngress(args []string) error {
	if len(args) > 0 && args[0] == "reload" {
		return errors.New("ingress: schild ingress reload is gone, use schild reload")
	}
	if len(args) > 0 && args[0] == "load" {
		return errors.New("ingress: schild ingress load is gone: write the Caddyfile that ingress.caddyfile names, then run schild reload")
	}
	if len(args) == 0 || args[0] != "validate" {
		return errors.New("ingress: schild ingress validate [--config FILE] [--adapt-only]")
	}
	fs := flag.NewFlagSet("ingress validate", flag.ExitOnError)
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path; only for the default storage root)")
	adaptOnly := fs.Bool("adapt-only", false, "check the Caddyfile only: no Caddy provisioning, no look at the certificate storage, log files and sockets (for machines without the server's files)")
	_ = fs.Parse(args[1:])
	cfg, _, err := config_file.Load(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("schild.yaml: valid (profile %s)\n", cfg.Profile)
	for _, w := range cfg.Warnings() {
		fmt.Printf("  WARN      %s\n", w)
	}
	if !cfg.CaddyIngress() {
		return errors.New("ingress validate: schild.yaml has no ingress.caddyfile")
	}
	dataDir := config_file.DataDir(cfg, *data)
	ing, note, err := operator_caddyfile.CheckForCommand(cfg, dataDir)
	if note != "" {
		fmt.Printf("  NOTE      %s\n", note)
	}
	fprintIngressReport(os.Stdout, cfg, ing, err)
	if err != nil {
		return command_line.Reported(err)
	}
	if *adaptOnly {
		// For machines without the server's files: the Caddyfile only. No
		// look at the data directory or the certificate storage, no
		// provisioning, no file access.
		fmt.Println("caddy provisioning: skipped (--adapt-only)")
		fmt.Println("not checked: data directory, certificate storage, log files and sockets (run without --adapt-only where schild runs, as the user it runs as)")
		fmt.Println("result: PASS (Caddyfile)")
		return nil
	}
	if err := validateStorage(ing, dataDir); err != nil {
		return err
	}
	if err := validateProvisioning(ing, dataDir); err != nil {
		return err
	}
	return validateFileAccess(ing, dataDir)
}

// refuse prints the result of a refusal. consequence says what it means; not every
// finding keeps schild from starting.
func refuse(what, consequence string, problems []string) error {
	fmt.Printf("result: REFUSE (%s); %s\n", what, consequence)
	return command_line.Reported(fmt.Errorf("ingress validate: %s; %s", strings.Join(problems, "; "), consequence))
}

// validateStorage checks where gateway.lock and the databases go, and where the
// certificate storage is: after a Caddy swap a copy of Caddy's. Both are checked
// before the first line of the verdict, so one run names every chown.
func validateStorage(ing *caddymodule.Ingress, dataDir string) error {
	var problems []string
	what, consequence := "certificate storage", ""
	if p := dataDirAccess(dataDir); p != "" {
		problems = append(problems, p)
		what, consequence = "data directory", "schild would not start"
		fmt.Printf("  REFUSE    %s; schild keeps its lock and databases there and would not start. Give it to the user schild runs as: %s\n", p, ownerCommand(dataDir))
	}
	if ing.StorageRoot != "" {
		st := storageAccess(ing.StorageRoot)
		// In a container the storage is part of the data volume: one chown
		// for the volume, as the documented copy command does.
		target := ing.StorageRoot
		if os.Geteuid() != 0 && readUnitSandbox().None && below(target, dataDir) {
			target = dataDir
		}
		for _, f := range st.findings() {
			problems = append(problems, f.Text)
			if consequence == "" {
				consequence = f.Consequence
			}
			fix := f.Fix
			if fix == "" {
				fix = "Give it to the user schild runs as: " + ownerCommand(target)
			}
			fmt.Printf("  REFUSE    %s: %s. %s\n", f.Text, f.Consequence, fix)
		}
		if len(problems) == 0 {
			n, _ := storedCertificates(ing.StorageRoot)
			switch {
			case n == 0:
				fmt.Printf("certificates: none in %s yet; schild obtains what the Caddyfile asks for at start\n", ing.StorageRoot)
			case os.Geteuid() == 0:
				fmt.Printf("certificates: %d in %s, reused at start\n", n, ing.StorageRoot)
			default:
				fmt.Printf("certificates: %d in %s, readable and writable for this user, reused at start\n", n, ing.StorageRoot)
			}
		}
	}
	if len(problems) > 0 {
		return refuse(what, consequence, problems)
	}
	return nil
}

// validateProvisioning lets Caddy build the config, without running it.
func validateProvisioning(ing *caddymodule.Ingress, dataDir string) error {
	// The temporary directory of the provisioning: the system's, else the
	// data directory, which was just checked (read-only container).
	if err := caddymodule.ValidateIngress(ing, dataDir); err != nil {
		fmt.Printf("  REFUSE    caddy: %v\n", err)
		return refuse("Caddy provisioning", "schild would not start", []string{"caddy: " + err.Error()})
	}
	fmt.Printf("caddy provisioning: valid (caddy %s)\n", caddymodule.CaddyVersion())
	// Caddy takes a DNS provider without a token; the first order would
	// find out.
	if bad := caddymodule.DNSTokenProblems(ing.JSON); len(bad) > 0 {
		for _, p := range bad {
			fmt.Printf("  REFUSE    %s\n", p)
		}
		return refuse("DNS provider", "schild would start, serve the certificates it holds and obtain or renew none that needs this token", bad)
	}
	return nil
}

// validateFileAccess checks for this user what the Caddyfile needs from the file
// system: provisioning opens no log file and dials no backend. It is the last check and
// prints the result.
func validateFileAccess(ing *caddymodule.Ingress, dataDir string) error {
	problems, warnings := fileAccess(os.Stdout, ing.JSON, dataDir)
	if len(problems) > 0 {
		return refuse("file access", "schild would not start", problems)
	}
	warnings += len(ing.Check.Warnings)
	if os.Geteuid() == 0 {
		fmt.Println("file access: checked as root, which may do everything; check as the service user: sudo -u schild schild ingress validate")
		warnings++
	} else {
		fmt.Println("file access: ok for this user")
	}
	if warnings > 0 {
		fmt.Printf("result: PASS with warnings (%d, see the lines above)\n", warnings)
	} else {
		fmt.Println("result: PASS")
	}
	return nil
}

// localChecks are the notes of `schild preflight` beyond the key check:
// data dir, geo database and listen addresses (ADR-0014).
func localChecks(cfg *config.Site, dataDir string) []string {
	var out []string
	if fi, err := os.Stat(dataDir); err != nil || !fi.IsDir() {
		out = append(out, fmt.Sprintf("note      data dir %s does not exist yet (created at start)", dataDir))
	} else {
		out = append(out, fmt.Sprintf("ok        data dir %s", dataDir))
	}
	// The same file and the same words as the start log (geo.MissingDatabaseNote).
	if geoPath, ok := geo.FindDatabaseFile(cfg.Geo.DBPath); ok {
		out = append(out, fmt.Sprintf("ok        geo database %s", geoPath))
	} else {
		out = append(out, "note      "+geo.MissingDatabaseNote(cfg.Geo))
	}
	out = append(out, geo.PreflightNotes(cfg.Geo, os.Getenv)...)
	checkListeners := []struct{ name, addr string }{{"dashboard", cfg.Listen.Dashboard}, {"metrics", cfg.Listen.Metrics}}
	if cfg.Listen.Health != "" {
		checkListeners = append(checkListeners, struct{ name, addr string }{"health", cfg.Listen.Health})
	}
	for _, l := range checkListeners {
		_, _, err := net.SplitHostPort(l.addr)
		switch {
		case err != nil:
			out = append(out, fmt.Sprintf("WARN      %s listen address %q is not host:port", l.name, l.addr))
		case listenaddr.Loopback(l.addr):
			out = append(out, fmt.Sprintf("ok        %s on %s (loopback; reach it with ssh -L)", l.name, l.addr))
		case l.name == "dashboard" && *cfg.Dashboard.Enabled:
			msg := dashboard.ExposedMsg
			if cfg.Dashboard.TLS.On() {
				msg = dashboard.ExposedTLSMsg
			}
			out = append(out, fmt.Sprintf("WARN      dashboard on %s: %s", l.addr, msg))
		case l.name == "health":
			out = append(out, fmt.Sprintf("ok        health on %s (dedicated readiness listener for load balancers)", l.addr))
		default:
			out = append(out, fmt.Sprintf("WARN      %s on %s is not loopback: make sure only you can reach it", l.name, l.addr))
		}
	}
	return out
}
