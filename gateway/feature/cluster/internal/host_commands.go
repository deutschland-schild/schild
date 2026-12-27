package internal

import (
	"context"
	"errors"
	"fmt"

	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// drainOperation takes a node of a group out of traffic and stops it (ADR-0010): the readiness
// answer turns to 503 at once, the gateway stops after the shutdown_delay like on SIGTERM.
var drainOperation = host_commands.Operation[drainRequest, drainAnswer]{Op: "cluster_drain", Audit: "cluster drain"}

type (
	drainRequest struct{}
	drainAnswer  struct {
		// ServesOn is how long the node answers requests until it stops, such as 15s.
		ServesOn string `json:"serves_on"`
	}
)

// HostCommands is `schild cluster drain` in the running gateway.
func (s *ClusterService) HostCommands() []host_commands.Command {
	return []host_commands.Command{drainOperation.AnsweredBy(s.drain)}
}

func (s *ClusterService) drain(ctx context.Context, _ drainRequest) (drainAnswer, error) {
	if !s.enabled {
		return drainAnswer{}, errors.New("this gateway is no node of a group; stop it with systemctl stop schild")
	}
	// The drain cannot fail and cannot be taken back, so its entry is
	// written first: without the entry the node stays in traffic.
	origin, _ := audit_log.OriginOf(ctx)
	entry := origin.Entry("cluster.drain")
	entry.Subject = s.state.node.ID()
	if err := s.state.auditLog.Write(ctx, entry); err != nil {
		s.state.core.Log.Error("drain refused: audit entry not written", "err", err)
		return drainAnswer{}, fmt.Errorf("the node stays in traffic, because the audit entry could not be written: %w", err)
	}
	s.state.core.EndProcess()
	return drainAnswer{ServesOn: duration_settings.Text(s.shutdownDelay)}, nil
}
