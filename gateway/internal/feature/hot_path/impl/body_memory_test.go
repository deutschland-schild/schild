package impl

import (
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
)

func TestBodyMemory(t *testing.T) {
	t.Parallel()
	if got := bodyMemory(memlimit.Result{Source: memlimit.SourceEnv, Limit: 1 << 30}); got != 1<<30 {
		t.Fatalf("GOMEMLIMIT: %d", got)
	}
	if got := bodyMemory(memlimit.Result{Source: memlimit.SourceCgroup, Limit: 1 << 30, Total: 2 << 30}); got != 2<<30 {
		t.Fatalf("cgroup: %d", got)
	}
	if got := bodyMemory(memlimit.Result{Source: memlimit.SourceNone}); bodylimit.InFlightLimit(0, got) != bodylimit.FallbackInFlight {
		t.Fatalf("unknown: %d", got)
	}
}
