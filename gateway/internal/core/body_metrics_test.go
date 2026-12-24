package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	metricsimpl "github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
)

// Every metric of body-limits.md section 6 is on the metrics port, also
// too_slow before the first abort.
func TestBodyMetricNames(t *testing.T) {
	Parallel(t)
	service := metricsimpl.NewMetricsService(metricsimpl.NewMetricsState())
	m := service.Metrics()
	m.BodyRate.Observe(1)
	m.BodyReadSeconds.Observe(1)
	w := httptest.NewRecorder()
	service.MetricsHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil).WithContext(context.Background()))
	body := w.Body.String()
	for _, name := range []string{bodylimit.PromBodiesInFlight, bodylimit.PromBodyBytesInFlight, bodylimit.PromBodySpoolBytes, bodylimit.PromBodiesBelowMinRate,
		bodylimit.PromBodyReadSeconds + "_bucket", bodylimit.PromBodyRate + "_bucket", bodylimit.PromBodiesAborted + `{reason="too_slow"} 0`,
		bodylimit.PromBodiesAborted + `{reason="share"} 0`, bodylimit.PromBodiesAborted + `{reason="client_gone"} 0`} {
		if !strings.Contains(body, name) {
			t.Fatalf("%s missing", name)
		}
	}
}
