package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/deutschland-schild/schild/contract/routes"
)

// RouteFuncs connects the dashboard API to the gateway's declarative cluster
// route manager (ClassRoutes).
type RouteFuncs struct {
	List   func() []routes.Route
	Get    func(id string) (routes.Route, bool)
	Put    func(ctx context.Context, r routes.Route) error
	Delete func(ctx context.Context, id string) error
}

func (s *Server) routeEndpoints(a func(string, http.HandlerFunc)) {
	a("GET "+apiPrefix+"/routes", s.listRoutes)
	a("GET "+apiPrefix+"/routes/{id}", s.getRoute)
	a("PUT "+apiPrefix+"/routes/{id}", s.op("putRoute", s.putRoute))
	a("DELETE "+apiPrefix+"/routes/{id}", s.op("deleteRoute", s.deleteRoute))
}

func (s *Server) listRoutes(w http.ResponseWriter, r *http.Request) {
	if s.Routes.List == nil {
		writeJSON(w, http.StatusOK, map[string]any{"routes": []routes.Route{}})
		return
	}
	list := s.Routes.List()
	if list == nil {
		list = []routes.Route{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": list})
}

func (s *Server) getRoute(w http.ResponseWriter, r *http.Request) {
	if s.Routes.Get == nil {
		problem(w, http.StatusNotFound, "not_found", "Route nicht gefunden.", nil)
		return
	}
	id := r.PathValue("id")
	rt, ok := s.Routes.Get(id)
	if !ok {
		problem(w, http.StatusNotFound, "not_found", "Route nicht gefunden.", nil)
		return
	}
	writeJSON(w, http.StatusOK, rt)
}

func (s *Server) putRoute(w http.ResponseWriter, r *http.Request) {
	if s.Routes.Put == nil {
		problem(w, http.StatusNotImplemented, "not_implemented", "Routen-API ist nicht aktiviert.", nil)
		return
	}
	var rt routes.Route
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rt); err != nil {
		problem(w, http.StatusBadRequest, "bad_request", "Ungültiges JSON: "+err.Error(), nil)
		return
	}
	id := r.PathValue("id")
	if rt.ID == "" {
		rt.ID = id
	} else if rt.ID != id {
		problem(w, http.StatusBadRequest, "bad_request", "route.id muss mit der URL übereinstimmen.", nil)
		return
	}
	if err := s.Routes.Put(r.Context(), rt); err != nil {
		routeProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rt)
}

func (s *Server) deleteRoute(w http.ResponseWriter, r *http.Request) {
	if s.Routes.Delete == nil {
		problem(w, http.StatusNotImplemented, "not_implemented", "Routen-API ist nicht aktiviert.", nil)
		return
	}
	id := r.PathValue("id")
	if err := s.Routes.Delete(r.Context(), id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			problem(w, http.StatusNotFound, "not_found", "Route nicht gefunden.", nil)
			return
		}
		routeProblem(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// routeProblem answers a call that the route manager refused. A refusal
// changed nothing on this gateway and wrote nothing to its group.
//   - 409 conflict: another route has one of the hosts.
//   - 503 route_not_stored: the change could not be made durable (the record
//     of the group, the file of a single gateway, or routes that cannot be
//     read). The same call may pass later.
//   - 400 route_rejected: the route does not keep its bounds, or Caddy or a
//     check of schild refused the load.
func routeProblem(w http.ResponseWriter, err error) {
	var coded interface{ RouteCode() string }
	code := ""
	if errors.As(err, &coded) {
		code = coded.RouteCode()
	}
	switch code {
	case "host_taken":
		problem(w, http.StatusConflict, "conflict", err.Error(), nil)
	case "not_stored", "unreadable":
		problem(w, http.StatusServiceUnavailable, "route_not_stored", err.Error(), nil)
	default:
		problem(w, http.StatusBadRequest, "route_rejected", err.Error(), nil)
	}
}
