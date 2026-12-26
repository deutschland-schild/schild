//go:build !release

package internal_test

import (
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// TestRequestsMonitoringOff: with the monitoring off as a whole, a filter by
// bot answers 409 requests_off like every other question about requests.
func TestRequestsMonitoringOff(t *testing.T) {
	h := apptest.New(t, apptest.Options{ModuleSettings: map[string]string{"monitoring": `{"enabled": false}`}})
	h.Login()
	now := time.Now()
	b := expect(t, h, "GET", "/requests?bot=googlebot&"+rangeQ(now.Add(-time.Hour), now), nil, 409, "Problem")
	if !strings.Contains(string(b), `"requests_off"`) {
		t.Fatalf("%s", b)
	}
}
