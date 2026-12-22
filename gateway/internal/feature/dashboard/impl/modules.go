package impl

import (
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// moduleRoutes registers the operations the modules bring.
func (s *Server) moduleRoutes(a func(string, http.HandlerFunc)) {
	for _, rt := range s.ModuleRoutes {
		h := func(w http.ResponseWriter, r *http.Request) {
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
			rt.Handler(w, r, c)
		}
		if unsafeMethod(rt.Method) {
			h = s.op(rt.Operation, h)
		}
		a(rt.Method+" "+apiPrefix+rt.Path, h)
	}
}
