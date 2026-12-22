package impl

import (
	"context"
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// moduleRoutes registers the operations the modules bring.
func (s *DashboardService) moduleRoutes(a func(string, http.HandlerFunc)) {
	for _, m := range modules.All[dashboard.HasRoutes](s.core) {
		for _, rt := range m.DashboardRoutes() {
			h := s.moduleRoute(rt)
			if unsafeMethod(rt.Method) {
				h = s.op(rt.Operation, h)
			}
			a(rt.Method+" "+apiPrefix+rt.Path, h)
		}
	}
}

func (s *DashboardService) moduleRoute(rt dashboard.Route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var c dashboard.Call
		if strings.Contains(rt.Path, "{website}") {
			ws, ok := s.website(w, r)
			if !ok {
				return
			}
			c.Website = ws
		}
		if se := sessionOf(r); se != nil {
			c.User = se.User
		}
		c.IP, c.Attribution = s.caller(r)
		rt.Handler(w, r, c)
	}
}

// serversSummary is the Server card of the overview, nil for none.
func (s *DashboardService) serversSummary(ctx context.Context) *dashboard.ServersSummary {
	m, ok, err := modules.Find[dashboard.HasServers](s.core)
	if err != nil {
		ratelog.Error(s.Log, "server card", "err", err)
	}
	if !ok {
		return nil
	}
	return m.ServersSummary(ctx)
}
