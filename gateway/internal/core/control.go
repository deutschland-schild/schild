package core

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// Control answers requests on the local control path (FEAT-12 addendum,
// ADR-0011).
//
// Every operation that changes something leaves an audit entry with the
// host account the command handed over as its actor (FEAT-16,
// contracts/audit.md section 4). A change in schild.db and its entry are one
// transaction; a change outside of it (the rules that run, the drain) has
// its entry written before the answer.
func (gw *Gateway) Control(ctx context.Context, req host_commands.Request) host_commands.Response {
	actor := auditlog.CLI(req.HostUser)
	switch req.Op {
	case host_commands.OpDrain:
		return gw.controlDrain(ctx, actor)
	default:
		return gw.moduleCommand(ctx, req, actor)
	}
}

// controlDrain is `schild cluster drain` on the control path.
func (gw *Gateway) controlDrain(ctx context.Context, actor auditlog.Actor) host_commands.Response {
	g := gw.Group()
	if g == nil {
		return host_commands.Response{Error: "this gateway is no node of a group; stop it with systemctl stop schild"}
	}
	// The drain cannot fail and cannot be taken back, so its entry is
	// written first: without the entry the node stays in traffic.
	if err := gw.Audit.Write(ctx, auditlog.Entry{Action: "cluster.drain", Operation: "cli:cluster drain", Actor: actor, Subject: g.Records().ID()}); err != nil {
		gw.log.Error("drain refused: audit entry not written", "err", err)
		return host_commands.Response{Error: "the node stays in traffic, because the audit entry could not be written: " + err.Error()}
	}
	gw.Drain()
	return host_commands.Response{OK: true}
}

// moduleCommand answers a command of a module. The module writes the audit
// entry in the transaction of its change, from the origin in the context.
func (gw *Gateway) moduleCommand(ctx context.Context, req host_commands.Request, actor auditlog.Actor) host_commands.Response {
	for _, m := range gw.modules.Load().hasCommands {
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
