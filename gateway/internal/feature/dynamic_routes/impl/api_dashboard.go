package impl

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// DashboardEndpoints are the operations of the route API in the dashboard API.
//
// The reads answer 503 when the gateway does not know its routes (its
// routes.json cannot be read), never an empty list or "not found"
// (contracts/cluster.md section 5, routes, "Files that cannot be read").
func (s *DynamicRoutesService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/routes", Operation: "listRoutes", Handler: s.listRoutes},
		{Method: "GET", Path: "/routes/{id}", Operation: "getRoute", Handler: s.getRoute},
		{Method: "PUT", Path: "/routes/{id}", Operation: "putRoute", Handler: s.putRoute},
		{Method: "DELETE", Path: "/routes/{id}", Operation: "deleteRoute", Handler: s.deleteRoute},
	}
}

func (s *DynamicRoutesService) listRoutes(w http.ResponseWriter, _ *http.Request, _ dashboard.Call) {
	list, err := s.ListRoutes()
	if err != nil {
		routeProblem(w, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, map[string][]routes.Route{"routes": list})
}

func (s *DynamicRoutesService) getRoute(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	id := r.PathValue("id")
	route, found, err := s.GetRoute(id)
	if err != nil {
		routeProblem(w, err)
		return
	}
	if !found {
		dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Route nicht gefunden.", nil)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, route)
}

func (s *DynamicRoutesService) putRoute(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	var route routes.Route
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&route); err != nil {
		dashboard.WriteProblem(w, http.StatusBadRequest, "bad_request", "Ungültiges JSON: "+err.Error(), nil)
		return
	}
	id := r.PathValue("id")
	if route.ID == "" {
		route.ID = id
	} else if route.ID != id {
		dashboard.WriteProblem(w, http.StatusBadRequest, "bad_request", "route.id muss mit der URL übereinstimmen.", nil)
		return
	}
	if err := s.PutRoute(r.Context(), route); err != nil {
		routeProblem(w, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, route)
}

func (s *DynamicRoutesService) deleteRoute(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	id := r.PathValue("id")
	if err := s.DeleteRoute(r.Context(), id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Route nicht gefunden.", nil)
			return
		}
		routeProblem(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// routeProblem answers a call that the route manager refused. A refusal
// wrote nothing to the group and left the routes of the gateway as they
// were; the text of a 503 says when the routes of before are not loaded
// again yet.
//   - 409 conflict: another route has one of the hosts.
//   - 503 route_not_stored: the change could not be made durable (the record
//     of the group, the file of a single gateway), or the routes cannot be
//     read, which refuses the reads too. The same call may pass later.
//   - 400 route_rejected: the route does not keep its bounds, or Caddy or a
//     check of schild refused the load.
func routeProblem(w http.ResponseWriter, err error) {
	switch RouteCode(err) {
	case RouteHostTaken:
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", err.Error(), nil)
	case RouteNotStored, RouteUnreadable:
		dashboard.WriteProblem(w, http.StatusServiceUnavailable, "route_not_stored", err.Error(), nil)
	default:
		dashboard.WriteProblem(w, http.StatusBadRequest, "route_rejected", err.Error(), nil)
	}
}

var _ dashboard.ProvidesDashboardEndpoints = (*DynamicRoutesService)(nil)
