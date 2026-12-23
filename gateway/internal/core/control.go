package core

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// Control answers requests on the local control path (FEAT-12 addendum,
// ADR-0011). The setup code goes back to the host command only; it is not
// logged.
//
// Every operation that changes something leaves an audit entry with the
// host account the command handed over as its actor (FEAT-16,
// contracts/audit.md section 4). A change in schild.db and its entry are one
// transaction; a change outside of it (the rules that run, the drain) has
// its entry written before the answer.
func (gw *Gateway) Control(ctx context.Context, req host_commands.Request) host_commands.Response {
	actor := auditlog.CLI(req.HostUser)
	switch req.Op {
	case host_commands.OpResetDashboard:
		return gw.controlResetDashboard(ctx, req.HostUser)
	case host_commands.OpSetupCode:
		return gw.controlSetupCode(ctx, actor)
	case host_commands.OpDrain:
		return gw.controlDrain(ctx, actor)
	default:
		return gw.moduleCommand(ctx, req, actor)
	}
}

// controlResetDashboard is `schild dashboard reset-password` on the control
// path.
func (gw *Gateway) controlResetDashboard(ctx context.Context, hostUser string) host_commands.Response {
	code, res, err := gw.resetDashboard(ctx, hostUser)
	if err != nil {
		gw.log.Error("dashboard access reset failed", "err", err)
		return host_commands.Response{Error: "reset failed: " + err.Error()}
	}
	return host_commands.Response{OK: true, SetupCode: code, UsersRemoved: res.UsersRemoved, SessionsEnded: res.SessionsEnded}
}

// controlSetupCode hands the first-run setup code to the host command only.
func (gw *Gateway) controlSetupCode(ctx context.Context, actor auditlog.Actor) host_commands.Response {
	// The same code as in the start log, for the host command only. It
	// gives nothing a reader of the log or `reset-password` would not get.
	if gw.Store.HasUsers(ctx) {
		return host_commands.Response{Error: "a dashboard password is already set, so there is no setup code. Lost the password? schild dashboard reset-password"}
	}
	code := gw.setupCode.FirstRunCode()
	if code == "" {
		return host_commands.Response{Error: "the dashboard access was reset: the setup code was shown once by schild dashboard reset-password and schild keeps only its hash. Run schild dashboard reset-password again for a new code"}
	}
	// Who saw the code is noted before it leaves; the entry never holds
	// it. Without the entry the code is not shown.
	if err := gw.Audit.Write(ctx, auditlog.Entry{Action: "password.setup_code_shown", Operation: "cli:dashboard setup-code", Actor: actor}); err != nil {
		gw.log.Error("setup code not shown: audit entry not written", "err", err)
		return host_commands.Response{Error: "the setup code is not shown, because the audit entry could not be written: " + err.Error()}
	}
	return host_commands.Response{OK: true, SetupCode: code}
}

// controlDrain is `schild cluster drain` on the control path.
func (gw *Gateway) controlDrain(ctx context.Context, actor auditlog.Actor) host_commands.Response {
	node := group.RecordsOf(gw.core())
	if node == nil {
		return host_commands.Response{Error: "this gateway is no node of a group; stop it with systemctl stop schild"}
	}
	// The drain cannot fail and cannot be taken back, so its entry is
	// written first: without the entry the node stays in traffic.
	if err := gw.Audit.Write(ctx, auditlog.Entry{Action: "cluster.drain", Operation: "cli:cluster drain", Actor: actor, Subject: node.ID()}); err != nil {
		gw.log.Error("drain refused: audit entry not written", "err", err)
		return host_commands.Response{Error: "the node stays in traffic, because the audit entry could not be written: " + err.Error()}
	}
	gw.Drain()
	return host_commands.Response{OK: true}
}

// moduleCommand answers a command of a module. The module writes the audit
// entry in the transaction of its change, from the origin in the context.
func (gw *Gateway) moduleCommand(ctx context.Context, req host_commands.Request, actor auditlog.Actor) host_commands.Response {
	for _, m := range modules.All[host_commands.HasCommands](gw.core()) {
		for _, c := range m.HostCommands() {
			if c.Op != req.Op {
				continue
			}
			if c.Operation != "" {
				ctx = auditlog.WithOrigin(ctx, auditlog.Origin{Operation: "cli:" + c.Operation, Actor: actor})
			}
			return c.Handler(ctx, req)
		}
	}
	return host_commands.Response{Error: "unknown operation"}
}

// auditWait is the time an audit entry has after a change that took long.
const auditWait = 30 * time.Second

// ResetAuditEntry is the audit entry of `schild dashboard reset-password`:
// the users and the sessions that were removed, by their number. account is
// the host account as the command saw it. The setup code and its hash are
// no part of it. The numbers stand as removed, so a reset of an access
// without a user (it still replaces the setup code) has its entry too.
func ResetAuditEntry(account string, res store.AccessReset) auditlog.Entry {
	return auditlog.Entry{Action: "password.reset", Operation: "cli:dashboard reset-password", Actor: auditlog.CLI(account),
		Before: map[string]any{"users": res.UsersRemoved, "sessions": res.SessionsEnded}}
}

// resetDashboard is `schild dashboard reset-password` in the running
// gateway: the reset, its event and its audit entry in one transaction of
// schild.db, then the new setup code replaces the one in memory and the
// event goes to the live view. Sessions live in the store only, so every
// old session cookie is invalid at once.
//
// Only the store is called inside the transaction; what takes the lock of
// the dashboard's setup code follows after it (store.InTx).
func (gw *Gateway) resetDashboard(ctx context.Context, account string) (string, store.AccessReset, error) {
	var (
		code string
		row  *store.EventRow
		res  store.AccessReset
	)
	err := gw.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		var err error
		code, row, res, err = dashboard_access.ResetAccess(ctx, gw.Store, gw.Config().NodeName, dashboard_access.ViaControlPath, account, time.Now().UTC())
		if err != nil {
			return err
		}
		rec.Add(ResetAuditEntry(account, res))
		return nil
	})
	if err != nil {
		return "", res, err
	}
	if !gw.setupCode.LoadPending(ctx) {
		return "", res, errors.New("the users and sessions are removed, but the new setup code could not be read back from the store; restart schild and use the code this command printed, or run it again")
	}
	if gw.Events != nil && row != nil {
		gw.Events.Bus().Notify()
	}
	gw.log.Warn("dashboard access reset on the host: users and sessions removed, first-run setup needs the code shown to the host command",
		"users_removed", res.UsersRemoved, "sessions_ended", res.SessionsEnded)
	return code, res, nil
}
