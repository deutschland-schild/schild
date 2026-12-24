package caddy_config

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
)

// PrintCaddyfileCheck prints the Caddyfile check with its result line.
func PrintCaddyfileCheck(w io.Writer, cfg *config.Site, ing *Ingress, err error) {
	PrintCaddyfileFindings(w, cfg, ing, err)
	if err == nil {
		fmt.Fprintln(w, "result: PASS (Caddyfile)")
	}
}

// PrintCaddyfileFindings prints the Caddyfile check: one line per site, the
// warnings and, when sites lack the schild directive, the lines to add
// (printImportAdvice) and the refusal. A pass gets no result line here:
// the full check of `schild ingress validate` ends with one result line.
func PrintCaddyfileFindings(w io.Writer, cfg *config.Site, ing *Ingress, err error) {
	fmt.Fprintf(w, "schild ingress\n  caddyfile %s\n", cfg.Ingress.Caddyfile)
	if ing != nil {
		fmt.Fprintf(w, "  storage   %s\n", ing.StorageRoot)
		for _, s := range ing.Check.Sites {
			state := "schild"
			switch {
			case s.Schild:
			case s.Off:
				state = "unprotected (schild off)"
			case len(s.Backends) > 0:
				state = "WITHOUT schild: " + strings.Join(s.Backends, ", ")
			case s.Files:
				state = "files without schild"
			default:
				state = "no backend"
			}
			fmt.Fprintf(w, "  site      %s: %s\n", s.Name(), state)
		}
		for _, added := range ing.Check.HostsOfModules {
			hosts := make([]string, len(added.Hosts))
			for i, host := range added.Hosts {
				hosts[i] = hostText(host)
			}
			fmt.Fprintf(w, "  module    %s added the sites of: %s\n", added.Module, strings.Join(hosts, ", "))
		}
		for _, warn := range ing.Check.Warnings {
			fmt.Fprintf(w, "  warning   %s\n", warn)
		}
		printLogrotate(w, ing.Check.RollDisabled)
	}
	if err != nil {
		// One line per check error (e.g. ingress.Message of each
		// rewrite_before_schild finding), else the error itself.
		if ing != nil && len(ing.Check.Errors) > 0 {
			for _, e := range ing.Check.Errors {
				fmt.Fprintf(w, "  REFUSE    %s\n", e)
			}
			printImportAdvice(w, cfg.Ingress.Caddyfile, ing.Check.Sites)
		} else {
			fmt.Fprintf(w, "  REFUSE    %v\n", err)
		}
		fmt.Fprintln(w, "result: REFUSE (Caddyfile); schild does not start")
	}
}

// printLogrotate prints the suggested logrotate rule (copytruncate) for
// every log file the Caddyfile writes with roll_disabled (ADR-0011). A
// suggestion next to the log_roll_disabled warning; it never changes the
// result.
func printLogrotate(w io.Writer, paths []string) {
	for _, p := range paths {
		fix := LogrotateSuggestion(p)
		fmt.Fprintf(w, "  suggest   logrotate rule for %s (file %s):\n", p, fix.Path)
		for _, l := range strings.Split(strings.TrimRight(fix.Content, "\n"), "\n") {
			fmt.Fprintf(w, "            %s\n", l)
		}
	}
}

var schildSnippetRe = regexp.MustCompile(`(?m)^[ \t]*\(schild\)[ \t]*\{`)

// printImportAdvice prints the lines a Caddyfile needs so that every site
// that reaches a backend runs schild: the snippet `(schild)` once and
// `import schild` per site. Nothing is printed when no site lacks it.
func printImportAdvice(w io.Writer, caddyfile string, sites []site_routes.SiteRoute) {
	var need, optional []string
	for _, s := range sites {
		switch {
		case s.Schild || s.Off:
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
	fmt.Fprintln(w, "    a site that shall stay without schild on purpose has this line instead:")
	fmt.Fprintln(w, "        schild off")
}
