package impl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/command_line"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/outbox"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// DashboardCommand is `schild dashboard`.
var DashboardCommand = command_line.Command{
	Name:  "dashboard",
	Short: "Shows the setup code or resets the dashboard access",
	Long: `  schild dashboard setup-code [--config FILE] [--data DIR]
      host only: print the one-time setup code of the first start again
      (needs a running schild without a dashboard password)
  schild dashboard reset-password [--config FILE] [--data DIR]
      host only: remove all dashboard users and sessions, print a new
      one-time setup code once; through the running gateway's control
      path, or directly while schild is stopped; events, settings and
      blocks stay; exit 0 done, 1 error or refused, 2 usage`,
	Run: runDashboardCommand,
}

const dashboardUsage = `schild dashboard setup-code [--config FILE] [--data DIR]

Host only. Prints the one-time setup code of the first start again, as long
as no dashboard password is set. It is the code from the start log
(setup_code); nothing is changed. Needs a running schild: the code lives in
its memory and a restart creates a new one.

schild dashboard reset-password [--config FILE] [--data DIR]

Host only (never reachable over HTTP, the dashboard or the agent API).
Removes every dashboard user and session and requires the first-run setup
again with a new one-time setup code. The code is printed here once; schild
keeps only its hash. Events, settings and blocks stay as they are. The
reset is recorded as the local event schild.dashboard.access_reset.v1.

Both commands leave an entry in the audit log (schild audit) with the host
account that ran them; the entry never holds the code.

While schild runs, the command goes through its admin socket
(<data>/caddy-admin.sock), so open sessions end at once. While schild is
stopped, it writes the store directly. If schild runs but its socket
does not answer, nothing is changed.

Exit codes: 0 done, 1 error or refused, 2 usage.
`

func runDashboardCommand(args []string) error {
	if len(args) == 0 || (args[0] != "reset-password" && args[0] != "setup-code") {
		fmt.Fprint(os.Stderr, dashboardUsage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("dashboard "+args[0], flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, dashboardUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", "", "schild.yaml (default $SCHILD_CONFIG or /etc/schild/schild.yaml)")
	data := fs.String("data", "", "data directory (default $SCHILD_DATA_DIR or storage.path)")
	if pos := command_line.ParseInterleaved(fs, args[1:]); len(pos) > 0 {
		fs.Usage()
		os.Exit(2)
	}
	cfg, _, err := caddy_config.LoadSettings(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if args[0] == "setup-code" {
		var settings config.DashboardConfig
		if err := caddy_config.ModuleSettings(*cfgPath, "dashboard", &settings); err != nil {
			return err
		}
		settings.SetDefaults()
		if err := settings.Check(); err != nil {
			return err
		}
		code, err := setupCode(ctx, caddy_config.DataDir(cfg, *data), command_line.Account())
		if err != nil {
			return err
		}
		printSetupCode(os.Stdout, code, settings.Listen, settings.TLS.On())
		return nil
	}
	r, err := resetPassword(ctx, cfg.NodeName, caddy_config.DataDir(cfg, *data), command_line.Account())
	if err != nil {
		return err
	}
	printReset(os.Stdout, r)
	return nil
}

// setupCode asks the running gateway of the data directory dir for the
// setup code of its first start. The gateway changes nothing; it notes in
// its audit log that the code was shown to account.
func setupCode(ctx context.Context, dir, account string) (string, error) {
	resp, err := host_commands.Call(ctx, dir, host_commands.Request{Op: host_commands.OpSetupCode, HostUser: account})
	switch {
	case err == nil && resp.OK:
		return resp.SetupCode, nil
	case err == nil:
		return "", fmt.Errorf("dashboard setup-code: %s", resp.Error)
	case errors.Is(err, host_commands.ErrUnavailable):
		return "", fmt.Errorf("dashboard setup-code: no running schild answers on %s (check --config, --data or SCHILD_DATA_DIR). "+
			"The setup code is created at every start while no password is set: start schild, then run this command again or look for setup_code in its log", host_commands.SocketPath(dir))
	}
	return "", fmt.Errorf("dashboard setup-code: %w", err)
}

func printSetupCode(w io.Writer, code, listen string, tlsOn bool) {
	fmt.Fprintf(w, "one-time setup code: %s\n", code)
	fmt.Fprintf(w, "open %s (from your own machine: ssh -L, or your VPN) and set the dashboard password with it.\n", dashboard.URL(listen, tlsOn))
	fmt.Fprintln(w, "the code is valid until a password is set or schild restarts.")
}

// resetResult is what `schild dashboard reset-password` did.
type resetResult struct {
	Via      string // dashboard_access.ViaHostCLI or dashboard_access.ViaControlPath
	Code     string
	Users    int
	Sessions int
}

// errGatewayUnreachable: the gateway holds the data directory, but its
// control path does not answer.
var errGatewayUnreachable = errors.New("dashboard reset-password: refused")

// resetPassword resets the dashboard access of the data directory dir:
// through the running gateway's control path when one answers, else
// directly in the store while holding the gateway lock. With a running
// gateway that does not answer it changes nothing. hostUser is the host
// account as the command saw it: the event takes it when it is a plain
// account name, the audit entry as it is.
func resetPassword(ctx context.Context, node, dir, hostUser string) (resetResult, error) {
	resp, err := host_commands.Call(ctx, dir, host_commands.Request{Op: host_commands.OpResetDashboard, HostUser: hostUser})
	switch {
	case err == nil && resp.OK:
		return resetResult{Via: dashboard_access.ViaControlPath, Code: resp.SetupCode, Users: resp.UsersRemoved, Sessions: resp.SessionsEnded}, nil
	case err == nil:
		return resetResult{}, fmt.Errorf("dashboard reset-password: the running schild refused: %s", resp.Error)
	case !errors.Is(err, host_commands.ErrUnavailable):
		return resetResult{}, fmt.Errorf("dashboard reset-password: %w (the reset may or may not have happened; run the command again)", err)
	}
	db := filepath.Join(dir, "schild.db")
	if _, err := os.Stat(db); err != nil {
		return resetResult{}, fmt.Errorf("dashboard reset-password: no store at %s (check --config, --data or SCHILD_DATA_DIR): %w", db, err)
	}
	release, err := host_commands.Lock(dir)
	if errors.Is(err, host_commands.ErrLocked) {
		return resetResult{}, fmt.Errorf("%w: schild is running (it holds %s), but its control path %s does not answer; nothing was changed. "+
			"Restart schild so it opens the control path, or stop schild and run this command again",
			errGatewayUnreachable, host_commands.LockPath(dir), host_commands.SocketPath(dir))
	}
	if err != nil {
		return resetResult{}, fmt.Errorf("dashboard reset-password: gateway lock: %w", err)
	}
	defer release()
	st, err := store.Open(db)
	if err != nil {
		return resetResult{}, err
	}
	defer st.Close()
	// schild is stopped: the reset, its event and its audit entry are one
	// transaction of the store; the gateway moves the entry at its next start.
	var code string
	var res stored_accounts.AccessReset
	err = outbox.ForStore(ctx, st, node).Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		var err error
		code, _, res, err = dashboard_access.ResetAccess(ctx, st, node, dashboard_access.ViaHostCLI, hostUser, time.Now().UTC())
		if err != nil {
			return err
		}
		rec.Add(dashboard_access.ResetAuditEntry(hostUser, res))
		return nil
	})
	if err != nil {
		return resetResult{}, err
	}
	return resetResult{Via: dashboard_access.ViaHostCLI, Code: code, Users: res.UsersRemoved, Sessions: res.SessionsEnded}, nil
}

func printReset(w io.Writer, r resetResult) {
	how := "directly in the store (schild is stopped)"
	if r.Via == dashboard_access.ViaControlPath {
		how = "through the running schild (control path)"
	}
	fmt.Fprintf(w, "dashboard access reset %s: %d user(s) removed, %d session(s) ended\n", how, r.Users, r.Sessions)
	fmt.Fprintf(w, "one-time setup code: %s\n", r.Code)
	fmt.Fprintln(w, "shown only now, schild keeps only its hash. Open the dashboard and set a new password with this code.")
	fmt.Fprintln(w, "events, settings and blocks are unchanged; the reset is recorded as the event schild.dashboard.access_reset.v1.")
}
