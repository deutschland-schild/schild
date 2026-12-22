//go:build !release

package impl_test

import (
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	dashboard "github.com/deutschland-schild/schild/gateway/internal/feature/dashboard/impl"
)

// dashboardOf is the dashboard of the config that runs.
func dashboardOf(h *apptest.Harness) *dashboard.DashboardService {
	return apptest.Module[*dashboard.DashboardService](h)
}
