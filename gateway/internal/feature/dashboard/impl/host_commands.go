package impl

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// HostCommands are `schild dashboard setup-code` and `reset-password` in the running gateway
// (FEAT-12 addendum, ADR-0011), also while the dashboard is switched off. The code goes back
// to the host command only; it is not logged here.
//
// Both write their audit entry themselves: each depends on what the command finds.
func (s *DashboardService) HostCommands() []host_commands.Command {
	return []host_commands.Command{
		{Op: host_commands.OpSetupCode, Handler: s.showSetupCode},
		{Op: host_commands.OpResetDashboard, Handler: s.resetByHost},
	}
}

// showSetupCode hands out the code of the start log. It gives nothing a reader of the log or
// `reset-password` would not get.
func (s *DashboardService) showSetupCode(ctx context.Context, req host_commands.Request) host_commands.Response {
	if s.accounts.HasUsers(ctx) {
		return host_commands.Response{Error: "a dashboard password is already set, so there is no setup code. Lost the password? schild dashboard reset-password"}
	}
	code := s.FirstRunCode()
	if code == "" {
		return host_commands.Response{Error: "the dashboard access was reset: the setup code was shown once by schild dashboard reset-password and schild keeps only its hash. Run schild dashboard reset-password again for a new code"}
	}
	// Who saw the code is noted before it leaves; the entry never holds
	// it. Without the entry the code is not shown.
	entry := audit_log.AuditEntry{Action: "password.setup_code_shown", Operation: "cli:dashboard setup-code", Actor: audit_log.CLI(req.HostUser)}
	if err := s.audit.Write(ctx, entry); err != nil {
		s.log.Error("setup code not shown: audit entry not written", "err", err)
		return host_commands.Response{Error: "the setup code is not shown, because the audit entry could not be written: " + err.Error()}
	}
	return host_commands.Response{OK: true, SetupCode: code}
}

func (s *DashboardService) resetByHost(ctx context.Context, req host_commands.Request) host_commands.Response {
	code, removed, err := s.resetAccess(ctx, req.HostUser)
	if err != nil {
		s.log.Error("dashboard access reset failed", "err", err)
		return host_commands.Response{Error: "reset failed: " + err.Error()}
	}
	return host_commands.Response{OK: true, SetupCode: code, UsersRemoved: removed.UsersRemoved, SessionsEnded: removed.SessionsEnded}
}

// resetAccess makes the reset, its event and its audit entry one transaction of schild.db.
// Then the new setup code replaces the one in memory and the event goes to the live view.
// Sessions live in the store only, so every old session cookie is invalid at once.
//
// Only the store is called inside the transaction; what takes the lock of the setup code
// follows after it (store.InTx).
func (s *DashboardService) resetAccess(ctx context.Context, account string) (code string, removed stored_accounts.AccessReset, err error) {
	var row *stored_events.EventRow
	err = s.audit.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		var err error
		code, row, removed, err = dashboard_access.ResetAccess(ctx, s.store, s.core.Settings.NodeName, dashboard_access.ViaControlPath, account, time.Now().UTC())
		if err != nil {
			return err
		}
		rec.Add(dashboard_access.ResetAuditEntry(account, removed))
		return nil
	})
	if err != nil {
		return "", removed, err
	}
	if !s.state.setupCode.LoadPending(ctx) {
		return "", removed, errors.New("the users and sessions are removed, but the new setup code could not be read back from the store; restart schild and use the code this command printed, or run it again")
	}
	if row != nil {
		s.events.NotifySubscribers()
	}
	s.log.Warn("dashboard access reset on the host: users and sessions removed, first-run setup needs the code shown to the host command",
		"users_removed", removed.UsersRemoved, "sessions_ended", removed.SessionsEnded)
	return code, removed, nil
}

// FirstRunCode is the setup code of the first start, "" once a password is set or after a
// reset.
func (s *DashboardService) FirstRunCode() string { return s.state.setupCode.FirstRunCode() }

// tellSetupCode writes to the log how to get in while nobody has a password.
func (s *DashboardService) tellSetupCode() {
	listener := s.Listener()
	if code := s.FirstRunCode(); code != "" && listener.Enabled {
		// One line, so `grep setup_code` on the log finds everything needed.
		s.log.Warn("FIRST START: the dashboard has no password yet. Open dashboard_url (from your own machine through ssh -L, see docs) and set one with setup_code. Show the code again: schild dashboard setup-code",
			"setup_code", code, "dashboard_url", dashboard.URL(listener.Address, listener.TLS()), "dashboard", listener.Address)
	}
	if s.state.setupCode.Pending() {
		s.log.Warn("dashboard: access was reset on the host. Set a new password with the one-time setup code shown by schild dashboard reset-password",
			"dashboard", listener.Address)
	}
}

var _ host_commands.ProvidesHostCommands = (*DashboardService)(nil)
