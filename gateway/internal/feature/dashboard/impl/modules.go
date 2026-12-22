package impl

import (
	"net/http"
	"strings"

	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// moduleRoutes registers the operations the modules bring. A reload makes the
// modules anew, so every call asks the module that runs at that time.
func (s *Server) moduleRoutes(a func(string, http.HandlerFunc)) {
	if s.ModuleRoutes == nil {
		return
	}
	for _, rt := range s.ModuleRoutes() {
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
			c.IP, c.Attribution = s.caller(r)
			for _, now := range s.ModuleRoutes() {
				if now.Method == rt.Method && now.Path == rt.Path {
					now.Handler(w, r, c)
					return
				}
			}
			http.NotFound(w, r)
		}
		if unsafeMethod(rt.Method) {
			h = s.op(rt.Operation, h)
		}
		a(rt.Method+" "+apiPrefix+rt.Path, h)
	}
}
