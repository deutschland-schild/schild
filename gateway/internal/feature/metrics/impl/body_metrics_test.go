package impl_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics/impl"
)

// Every metric of body-limits.md section 6 is on the metrics port, also
// too_slow before the first abort.
func TestBodyMetricNames(t *testing.T) {
	service := impl.NewMetricsService(config.MetricsConfig{}, modules.SchildCore{}, impl.NewMetricsState())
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
