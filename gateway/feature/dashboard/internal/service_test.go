//go:build !release

package internal_test

import (
	dashboard "github.com/deutschland-schild/schild/gateway/feature/dashboard/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// dashboardOf is the dashboard of the config that runs.
func dashboardOf(h *apptest.Harness) *dashboard.DashboardService {
	return h.Module[*dashboard.DashboardService]()
}
