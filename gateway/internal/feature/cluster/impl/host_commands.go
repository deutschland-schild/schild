package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// HostCommands is `schild cluster drain` in the running gateway (ADR-0010).
func (s *ClusterService) HostCommands() []host_commands.Command {
	return []host_commands.Command{{Op: host_commands.OpDrain, Operation: "cluster drain", Handler: s.drain}}
}

func (s *ClusterService) drain(ctx context.Context, _ host_commands.Request) host_commands.Response {
	if !s.enabled {
		return host_commands.Response{Error: "this gateway is no node of a group; stop it with systemctl stop schild"}
	}
	// The drain cannot fail and cannot be taken back, so its entry is
	// written first: without the entry the node stays in traffic.
	origin, _ := audit_log.OriginOf(ctx)
	entry := origin.Entry("cluster.drain")
	entry.Subject = s.state.node.ID()
	if err := s.state.core.Audit.Write(ctx, entry); err != nil {
		s.state.core.Log.Error("drain refused: audit entry not written", "err", err)
		return host_commands.Response{Error: "the node stays in traffic, because the audit entry could not be written: " + err.Error()}
	}
	s.state.core.ForCluster.EndProcess()
	return host_commands.Response{OK: true}
}
