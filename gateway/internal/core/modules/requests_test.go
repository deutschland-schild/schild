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
	for path, want := range map[string]int{"/readyz": 503, "/health": 503, "/healthz": 200, "/metrics": 404} {
		answer := httptest.NewRecorder()
		modules.HealthHandler(func() modules.TakesRequests { return modules.NobodyTakesRequests }).ServeHTTP(answer, httptest.NewRequest(http.MethodGet, path, nil))
		if answer.Code != want {
			t.Errorf("%s answers %d, want %d", path, answer.Code, want)
		}
	}
}
