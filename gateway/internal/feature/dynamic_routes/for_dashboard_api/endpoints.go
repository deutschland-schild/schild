package for_dashboard_api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/deutschland-schild/schild/contract/routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
)

type routeEndpoints struct {
	dynamicRoutes dynamic_routes.DynamicRoutes
}

// Endpoints are the operations on routes. The reads answer 503 when the gateway does not
// know its routes, never an empty list or "not found" (contracts/cluster.md section 5,
// routes, "Files that cannot be read").
func Endpoints(dynamicRoutes dynamic_routes.DynamicRoutes) []dashboard.Endpoint {
	e := &routeEndpoints{dynamicRoutes: dynamicRoutes}
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/routes", Operation: "listRoutes", Handler: e.listRoutes},
		{Method: "GET", Path: "/routes/{id}", Operation: "getRoute", Handler: e.getRoute},
		{Method: "PUT", Path: "/routes/{id}", Operation: "putRoute", Handler: e.putRoute},
		{Method: "DELETE", Path: "/routes/{id}", Operation: "deleteRoute", Handler: e.deleteRoute},
	}
}

func (e *routeEndpoints) listRoutes(w http.ResponseWriter, _ *http.Request, _ dashboard.Call) {
	list, err := e.dynamicRoutes.List()
	if err != nil {
		routeProblem(w, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, map[string][]routes.Route{"routes": list})
}

func (e *routeEndpoints) getRoute(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	id := r.PathValue("id")
	route, found, err := e.dynamicRoutes.Get(id)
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

func (e *routeEndpoints) putRoute(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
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
	if err := e.dynamicRoutes.Put(r.Context(), route); err != nil {
		routeProblem(w, err)
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, route)
}

func (e *routeEndpoints) deleteRoute(w http.ResponseWriter, r *http.Request, _ dashboard.Call) {
	id := r.PathValue("id")
	if err := e.dynamicRoutes.Delete(r.Context(), id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			dashboard.WriteProblem(w, http.StatusNotFound, "not_found", "Route nicht gefunden.", nil)
			return
		}
		routeProblem(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// routeProblem answers a call that was refused:
//
//   - 409 conflict: another route has one of the hosts.
//   - 503 route_not_stored: the change could not be stored, or the routes cannot be read,
//     which refuses the reads too. The same call may pass later.
//   - 400 route_rejected: the route breaks a rule, or Caddy or a check of schild refused the
//     load.
func routeProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dynamic_routes.ErrHostTaken):
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", err.Error(), nil)
	case errors.Is(err, dynamic_routes.ErrNotStored), errors.Is(err, dynamic_routes.ErrUnreadable):
		dashboard.WriteProblem(w, http.StatusServiceUnavailable, "route_not_stored", err.Error(), nil)
	default:
		dashboard.WriteProblem(w, http.StatusBadRequest, "route_rejected", err.Error(), nil)
	}
}
