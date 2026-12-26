package internal

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/feature/events/stored_events"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// Both write their audit entry themselves, so they have no name for the audit log here: each
// entry depends on what the command finds.
var (
	// setupCodeOperation returns the first-run setup code again while no dashboard password
	// is set. It changes nothing.
	setupCodeOperation = host_commands.Operation[setupCodeRequest, setupCodeAnswer]{Op: "dashboard_setup_code"}
	// resetPasswordOperation removes the dashboard users and sessions and returns a new
	// one-time setup code.
	resetPasswordOperation = host_commands.Operation[resetPasswordRequest, resetPasswordAnswer]{Op: "dashboard_reset_password"}
)

type (
	setupCodeRequest struct{}
	// setupCodeAnswer goes to the host command that asked and nowhere else.
	setupCodeAnswer struct {
		SetupCode string `json:"setup_code"`
	}

	resetPasswordRequest struct{}
	// resetPasswordAnswer goes to the host command that asked and nowhere else: schild keeps
	// only the hash of the code.
	resetPasswordAnswer struct {
		SetupCode     string `json:"setup_code"`
		UsersRemoved  int    `json:"users_removed"`
		SessionsEnded int    `json:"sessions_ended"`
	}
)

// HostCommands are `schild dashboard setup-code` and `reset-password` in the running gateway
// (FEAT-12 addendum, ADR-0011), also while the dashboard is switched off. The code goes back
// to the host command only; it is not logged here.
func (s *DashboardService) HostCommands() []host_commands.Command {
	return []host_commands.Command{
		setupCodeOperation.AnsweredBy(s.showSetupCode),
		resetPasswordOperation.AnsweredBy(s.resetByHost),
	}
}

// showSetupCode hands out the code of the start log. It gives nothing a reader of the log or
// `reset-password` would not get.
func (s *DashboardService) showSetupCode(ctx context.Context, _ setupCodeRequest) (setupCodeAnswer, error) {
	if s.accounts.HasUsers(ctx) {
		return setupCodeAnswer{}, errors.New("a dashboard password is already set, so there is no setup code. Lost the password? schild dashboard reset-password")
	}
	code := s.FirstRunCode()
	if code == "" {
		return setupCodeAnswer{}, errors.New("the dashboard access was reset: the setup code was shown once by schild dashboard reset-password and schild keeps only its hash. Run schild dashboard reset-password again for a new code")
	}
	// Who saw the code is noted before it leaves; the entry never holds
	// it. Without the entry the code is not shown.
	caller, _ := host_commands.CallerOf(ctx)
	entry := audit_log.AuditEntry{Action: "password.setup_code_shown", Operation: "cli:dashboard setup-code", Actor: audit_log.CLI(caller.HostUser)}
	if err := s.audit.Write(ctx, entry); err != nil {
		s.log.Error("setup code not shown: audit entry not written", "err", err)
		return setupCodeAnswer{}, fmt.Errorf("the setup code is not shown, because the audit entry could not be written: %w", err)
	}
	return setupCodeAnswer{SetupCode: code}, nil
}

func (s *DashboardService) resetByHost(ctx context.Context, _ resetPasswordRequest) (resetPasswordAnswer, error) {
	caller, _ := host_commands.CallerOf(ctx)
	code, removed, err := s.resetAccess(ctx, caller.HostUser)
	if err != nil {
		s.log.Error("dashboard access reset failed", "err", err)
		return resetPasswordAnswer{}, fmt.Errorf("reset failed: %w", err)
	}
	return resetPasswordAnswer{SetupCode: code, UsersRemoved: removed.UsersRemoved, SessionsEnded: removed.SessionsEnded}, nil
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
		code, row, removed, err = dashboard_access.ResetAccess(ctx, s.store, s.core.NodeName, dashboard_access.ViaControlPath, account, time.Now().UTC())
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
