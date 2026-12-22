package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/control"
)

const ingressReloadUsage = `schild ingress reload [--config FILE] [--data DIR] [--force] [--file]

Host only. The running gateway reads its Caddyfile again and puts it in force
without a restart: websites, backends, headers, TLS. Requests that run end with
the Caddyfile they started with; a WebSocket ends unless its reverse_proxy has
stream_close_delay. Counters, blocks and the state of a cluster stay.

Everything a start checks is checked first. A Caddyfile that schild refuses
leaves the running one in place, and the command fails with the reason. Also
refused, because it needs a restart: other listen addresses and another
certificate storage. schild.yaml is not read again, a list like
ingress.unprotected_sites is the one of the start.

--force loads a Caddyfile that did not change, for certificate files it names.
--file reads ingress.caddyfile and drops a Caddyfile that schild ingress load
sent. Without it the reload reads the sent Caddyfile while there is one, and
says so.
--check runs the checks of schild and changes nothing. The provisioning of
Caddy is not part of it: schild ingress validate does that for a file.
--json prints one JSON object in place of the text (see schild ingress load -h).

In a cluster the command acts on this node only: run it on every node.

Exit codes: 0 done or unchanged, 1 error or refused, 2 usage.
`

func cmdIngressReload(args []string) error {
	fs := flag.NewFlagSet("ingress reload", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), ingressReloadUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	force := fs.Bool("force", false, "load the Caddyfile also when it did not change")
	check := fs.Bool("check", false, "run the checks and change nothing")
	file := fs.Bool("file", false, "read ingress.caddyfile and drop a Caddyfile that schild ingress load sent")
	asJSON := fs.Bool("json", false, "print one JSON object in place of the text")
	parseIngressFlags(fs, args)
	if fs.NArg() != 0 {
		return ingressUsage(fs, args, "reload takes no argument: "+fs.Arg(0))
	}
	cfg, _, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return ingressNotSent("reload", *asJSON, os.Stdout, "no_config", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return callIngress(ctx, app.DataDir(cfg, *data), "reload", control.Request{Op: control.OpIngressReload, Force: *force, Check: *check, File: *file, HostUser: hostAccount(os.Getenv, currentUser)}, *asJSON, os.Stdout)
}

// parseIngressFlags parses args as flag.ExitOnError does: -h prints the
// usage and ends with 0, a flag error ends with 2.
func parseIngressFlags(fs *flag.FlagSet, args []string) {
	if code, done := ingressFlagError(fs.Parse(args), args, os.Stdout); done {
		os.Exit(code)
	}
}

// ingressFlagError is what a result of flag.Parse means: the exit code, and
// whether the command ends. A flag error prints the object of --json first
// when the arguments ask for it, so that a program always reads one.
func ingressFlagError(err error, args []string, w io.Writer) (code int, done bool) {
	switch {
	case err == nil:
		return 0, false
	case errors.Is(err, flag.ErrHelp):
		return 0, true
	}
	if wantsJSON(args) {
		printIngressJSON(w, ingressAnswer{Result: "failed", Error: &ingressProblem{Code: "usage", Message: err.Error() + "; nothing was changed"}})
	}
	return 2, true
}

// wantsJSON reports whether args ask for --json, wherever it stands and
// whatever else is wrong with them: --json after FILE, next to an unknown
// flag, with a value that is no boolean. Only a value that reads as false
// says no.
func wantsJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		name, value, has := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "json" {
			continue
		}
		if on, err := strconv.ParseBool(value); has && err == nil && !on {
			continue
		}
		return true
	}
	return false
}

// ingressUsage ends the command with exit code 2. When the arguments ask
// for --json it prints the object first, so that a program always reads one.
func ingressUsage(fs *flag.FlagSet, args []string, msg string) error {
	if wantsJSON(args) {
		printIngressJSON(os.Stdout, ingressAnswer{Result: "failed", Error: &ingressProblem{Code: "usage", Message: msg + "; nothing was changed"}})
	}
	fmt.Fprintln(fs.Output(), msg)
	fs.Usage()
	os.Exit(2)
	return nil
}

// ingressNotSent reports an error of the command itself: the gateway was not
// asked, nothing changed.
func ingressNotSent(cmd string, asJSON bool, w io.Writer, code string, err error) error {
	if asJSON {
		printIngressJSON(w, ingressAnswer{Result: "failed", Error: &ingressProblem{Code: code, Message: err.Error() + "; nothing was changed"}})
	}
	return fmt.Errorf("ingress %s: %w", cmd, err)
}

// reloadIngress asks the running gateway of the data directory dir. The
// gateway writes the audit entry with account as the actor.
func reloadIngress(ctx context.Context, dir, account string, force bool, w io.Writer) error {
	return callIngress(ctx, dir, "reload", control.Request{Op: control.OpIngressReload, Force: force, HostUser: account}, false, w)
}

const ingressLoadUsage = `schild ingress load [--config FILE] [--data DIR] [--force] [--check] [--json] FILE|-

Host only. Sends a whole Caddyfile to the running gateway: FILE, or standard
input with "-". The gateway checks it as schild ingress reload does, keeps it
in its data directory (ingress/sent.caddyfile) and puts it in force without a
restart. For a program that builds the Caddyfile, such as the panel of a
hoster.

schild does not write ingress.caddyfile. From the load on the sent Caddyfile
is the one in force: a start and schild ingress reload read it, and the file
of schild.yaml is not read until schild ingress reload --file.

A Caddyfile that schild refuses changes nothing: the running one stays, and
so does the one a start reads. The same refusals as schild ingress reload.
Files that the Caddyfile imports are not sent: they are read on this host,
relative to ingress.caddyfile. At most 8 MiB, valid UTF-8.

--check runs the checks of schild on the Caddyfile and changes nothing. The
provisioning of Caddy is not part of it: that happens at the load.

--json prints one JSON object on standard output in place of the text:

  {"result": "loaded", "websites": 2, "sha256": "…", "warnings": [], "error": null}

result   loaded | unchanged | accepted (--check) | refused | failed
sha256   of the Caddyfile text in force after the call: the new one after a
         load, the running one after a refusal or a check; "" when the
         command did not ask the gateway or the gateway gave no answer
error    null, or {"code": "…", "message": "…"}.
         Codes of refused (nothing changed): invalid_caddyfile,
         check_refused, needs_restart, website_locked, changed_while_read,
         not_writable, caddy_refused, busy, not_ingress, unsupported (the
         gateway is older than the command).
         Codes of failed: usage, no_config, no_file (the command did not ask
         the gateway, nothing changed), unavailable (no gateway answers,
         nothing changed), no_access (the control path belongs to another
         user, nothing changed), not_stored (the Caddyfile runs, and a start
         reads the one before: send it again), not_audited (the Caddyfile
         runs and is stored, its entry in the audit log is missing),
         unknown_outcome (the answer was lost, the log of the gateway
         says).

In a cluster the command acts on this node only: run it on every node.

Exit codes: 0 done or unchanged, 1 error or refused, 2 usage.
`

func cmdIngressLoad(args []string) error {
	fs := flag.NewFlagSet("ingress load", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), ingressLoadUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	force := fs.Bool("force", false, "load the Caddyfile also when it gives the config that runs")
	check := fs.Bool("check", false, "run the checks and change nothing")
	asJSON := fs.Bool("json", false, "print one JSON object in place of the text")
	parseIngressFlags(fs, args)
	if fs.NArg() != 1 {
		// Flags after FILE are arguments for the flag package.
		return ingressUsage(fs, args, "load takes one argument, FILE or -, after the flags")
	}
	var in io.Reader = os.Stdin
	if name := fs.Arg(0); name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return ingressNotSent("load", *asJSON, os.Stdout, "no_file", err)
		}
		defer f.Close()
		in = f
	}
	cfg, _, err := app.LoadConfig(*cfgPath)
	if err != nil {
		return ingressNotSent("load", *asJSON, os.Stdout, "no_config", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return loadIngress(ctx, app.DataDir(cfg, *data), in, control.Request{Force: *force, Check: *check, HostUser: hostAccount(os.Getenv, currentUser)}, *asJSON, os.Stdout)
}

// loadIngress sends the Caddyfile of in to the running gateway of the data
// directory dir. Of req, Force, Check and HostUser count.
func loadIngress(ctx context.Context, dir string, in io.Reader, req control.Request, asJSON bool, w io.Writer) error {
	text, err := io.ReadAll(io.LimitReader(in, app.MaxCaddyfile+1))
	if err != nil {
		// A directory, or a file that cannot be read: no Caddyfile to judge.
		return ingressNotSent("load", asJSON, w, "no_file", err)
	}
	switch {
	case len(text) > app.MaxCaddyfile:
		err = fmt.Errorf("the Caddyfile has more than %d bytes; nothing was changed", app.MaxCaddyfile)
	case !utf8.Valid(text):
		// The text travels as JSON, which would replace such a byte.
		err = errors.New("the Caddyfile is not valid UTF-8; nothing was changed")
	}
	if err != nil {
		if asJSON {
			printIngressJSON(w, ingressAnswer{Result: "refused", Error: &ingressProblem{Code: app.IngressInvalid, Message: err.Error()}})
		}
		return fmt.Errorf("ingress load: %w", err)
	}
	req.Op, req.Caddyfile = control.OpIngressLoad, string(text)
	return callIngress(ctx, dir, "load", req, asJSON, w)
}

// ingressAnswer is what --json prints.
type ingressAnswer struct {
	Result   string          `json:"result"`
	Websites int             `json:"websites"`
	SHA256   string          `json:"sha256"`
	Warnings []string        `json:"warnings"`
	Error    *ingressProblem `json:"error"`
}

type ingressProblem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func printIngressJSON(w io.Writer, a ingressAnswer) {
	if a.Warnings == nil {
		a.Warnings = []string{}
	}
	b, _ := json.Marshal(a)
	fmt.Fprintf(w, "%s\n", b)
}

func callIngress(ctx context.Context, dir, cmd string, req control.Request, asJSON bool, w io.Writer) error {
	if req.Check {
		// An operation of its own: a gateway that does not know --check must
		// not take it for a reload.
		req.Op += "_check"
	}
	resp, err := control.Call(ctx, dir, req)
	if err != nil {
		code, msg := "unknown_outcome", fmt.Sprintf("%v (it may or may not have happened; the log of the gateway says so)", err)
		switch {
		case errors.Is(err, control.ErrUnavailable) && errors.Is(err, fs.ErrPermission):
			code, msg = "no_access", "no access to the control path of schild; nothing was changed. Run the command as the user of schild or as root"
		case errors.Is(err, control.ErrUnavailable) && cmd == "load":
			code, msg = "unavailable", "schild does not answer on its control path; nothing was changed. Start the gateway and send the Caddyfile again"
		case errors.Is(err, control.ErrUnavailable):
			code, msg = "unavailable", "schild does not answer on its control path; nothing was changed, a stopped gateway reads its Caddyfile at its next start"
		}
		if asJSON {
			printIngressJSON(w, ingressAnswer{Result: "failed", Error: &ingressProblem{Code: code, Message: msg}})
		}
		return fmt.Errorf("ingress %s: %s", cmd, msg)
	}
	ans := ingressAnswer{Websites: resp.Websites, SHA256: resp.SHA256, Warnings: resp.Warnings}
	if !resp.OK && resp.Code == "" {
		// An answer without a code is none of this command: a gateway older
		// than the command does not know the operation or its fields.
		resp.Code = "unsupported"
	}
	switch {
	case resp.Code == app.IngressNotStored, resp.Code == app.IngressNotAudited:
		ans.Result, ans.Error = "failed", &ingressProblem{Code: resp.Code, Message: resp.Error}
	case !resp.OK:
		ans.Result, ans.Error = "refused", &ingressProblem{Code: resp.Code, Message: resp.Error}
	case resp.Checked:
		ans.Result = "accepted"
	case resp.Unchanged:
		ans.Result = "unchanged"
	default:
		ans.Result = "loaded"
	}
	if asJSON {
		printIngressJSON(w, ans)
	} else {
		for _, m := range resp.Warnings {
			fmt.Fprintf(w, "  warning   %s\n", m)
		}
		switch {
		case ans.Result == "accepted" && resp.Unchanged:
			fmt.Fprintf(w, "Caddyfile accepted, it gives the config that runs: %d websites; nothing was changed\n", resp.Websites)
		case ans.Result == "accepted":
			fmt.Fprintf(w, "Caddyfile accepted: %d websites; nothing was changed\n", resp.Websites)
		case ans.Result == "unchanged":
			fmt.Fprintf(w, "Caddyfile unchanged: %d websites\n", resp.Websites)
		case ans.Result == "loaded" && cmd == "load":
			fmt.Fprintf(w, "Caddyfile loaded and kept in the data directory: %d websites\n", resp.Websites)
		case ans.Result == "loaded":
			fmt.Fprintf(w, "Caddyfile reloaded: %d websites\n", resp.Websites)
		}
	}
	if resp.Code == app.IngressNotStored {
		return fmt.Errorf("ingress %s: %s", cmd, resp.Error)
	}
	if resp.Code == app.IngressNotAudited {
		return fmt.Errorf("ingress %s: the Caddyfile is in force (%d websites), but the change is not in the audit log: %s", cmd, resp.Websites, resp.Error)
	}
	if !resp.OK {
		return fmt.Errorf("ingress %s: refused, the running Caddyfile stays: %s", cmd, resp.Error)
	}
	return nil
}
