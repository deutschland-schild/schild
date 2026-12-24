//go:build !release

package caddymodule_test

import (
	"net/http"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// A build without the module serves its websites. Nothing is done once per period then.
func TestBuildWithoutJobs(t *testing.T) {
	h := apptest.New(t, apptest.Options{Without: "schild.jobs"})
	resp := h.Visit("GET", "/", "203.0.113.77", "", "")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("a request without the jobs: %d", resp.StatusCode)
	}
	if n := h.Hits.Load(); n != 1 {
		t.Errorf("the backend got %d requests, want 1", n)
	}
}
