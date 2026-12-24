package audit_log_test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
)

// FEAT-16: a change by a command names the command and the account on the host. The core
// says only who calls.
func TestOriginOfAHostCommand(t *testing.T) {
	ctx := host_commands.WithCaller(t.Context(), host_commands.Caller{Operation: "allow.add", HostUser: "root"})
	want := audit_log.Origin{Operation: "cli:allow.add", Actor: audit_log.CLI("root")}
	if got, ok := audit_log.OriginOf(ctx); !ok || got != want {
		t.Errorf("origin %+v, want %+v", got, want)
	}
	own := audit_log.Origin{Operation: "own"}
	if got, _ := audit_log.OriginOf(audit_log.WithOrigin(ctx, own)); got != own {
		t.Errorf("origin %+v, want the one set by hand", got)
	}
	if _, ok := audit_log.OriginOf(t.Context()); ok {
		t.Error("an origin without a caller")
	}
}
