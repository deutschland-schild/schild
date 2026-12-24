package core

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// Control answers requests on the local control path (FEAT-12 addendum, ADR-0011): the
// commands of the modules.
//
// Every operation that changes something leaves an audit entry with the host account the
// command handed over as its actor (FEAT-16, contracts/audit.md section 4). The module writes
// it, from the origin in the context: a change in schild.db and its entry are one transaction,
// and a change outside of it (the rules that run, the drain) has its entry written before the
// answer.
func (gw *Gateway) Control(ctx context.Context, req host_commands.Request) host_commands.Response {
	for _, m := range gw.modules.Load().hasCommands {
		for _, c := range m.HostCommands() {
			if c.Op != req.Op {
				continue
			}
			if c.Operation != "" {
				ctx = audit_log.WithOrigin(ctx, audit_log.Origin{Operation: "cli:" + c.Operation, Actor: audit_log.CLI(req.HostUser)})
			}
			return c.Handler(ctx, req)
		}
	}
	return host_commands.Response{Error: "unknown operation"}
}
