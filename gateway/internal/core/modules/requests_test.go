package modules_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// RFC-0174: without a module that takes the requests a balancer sends none here.
func TestNobodyTakesRequestsIsNeverReady(t *testing.T) {
	modules.NobodyTakesRequests.TakeOver()
	if modules.NobodyTakesRequests.Ready() {
		t.Error("ready, and nobody checks the requests")
	}
	answer := httptest.NewRecorder()
	modules.NobodyServesMetrics.MetricsHandler().ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if answer.Code != http.StatusNotFound {
		t.Errorf("/metrics without its module answers %d", answer.Code)
	}
}
