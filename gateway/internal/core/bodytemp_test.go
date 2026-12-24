package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/memlimit"
	metricsimpl "github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
)

func TestBodyMemory(t *testing.T) {
	Parallel(t)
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

// Every metric of body-limits.md section 6 is on the metrics port, also
// too_slow before the first abort.
func TestBodyMetricNames(t *testing.T) {
	Parallel(t)
	service := metricsimpl.NewMetricsService(metricsimpl.NewMetricsState())
	m := service.Metrics()
	m.BodyRate.Observe(1)
	m.BodyReadSeconds.Observe(1)
	w := httptest.NewRecorder()
	service.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil).WithContext(context.Background()))
	body := w.Body.String()
	for _, name := range []string{bodylimit.PromBodiesInFlight, bodylimit.PromBodyBytesInFlight, bodylimit.PromBodySpoolBytes, bodylimit.PromBodiesBelowMinRate,
		bodylimit.PromBodyReadSeconds + "_bucket", bodylimit.PromBodyRate + "_bucket", bodylimit.PromBodiesAborted + `{reason="too_slow"} 0`,
		bodylimit.PromBodiesAborted + `{reason="share"} 0`, bodylimit.PromBodiesAborted + `{reason="client_gone"} 0`} {
		if !strings.Contains(body, name) {
			t.Fatalf("%s missing", name)
		}
	}
}
