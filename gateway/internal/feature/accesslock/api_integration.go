package accesslock

import (
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// IntegrationRoutes are the operations of the access lock and the maintenance
// mode in the integration API.
func (a *Service) IntegrationRoutes() []integrationapi.Route {
	return []integrationapi.Route{
		{Method: "GET", Path: "/access", Operation: "getAccess", Capability: contract.CapAccessWrite, Handler: a.portalGet},
		{Method: "PUT", Path: "/access", Operation: "setAccess", Capability: contract.CapAccessWrite, Change: "access_lock.set", Handler: a.portalSet},
		{Method: "DELETE", Path: "/access", Operation: "removeAccess", Capability: contract.CapAccessWrite, Change: "access_lock.remove", Handler: a.portalRemove},
		{Method: "PUT", Path: "/maintenance", Operation: "setMaintenance", Capability: contract.CapAccessWrite, Change: "maintenance.set", Handler: a.portalMaintenance},
	}
}

// PortalProtection is the protection of a website for a portal. It never holds
// a password.
type PortalProtection struct {
	Scope       string   `json:"scope"`
	Paths       []string `json:"paths"`
	Except      []string `json:"except"`
	Password    bool     `json:"password"`
	Addresses   []string `json:"addresses"`
	OwnNetworks bool     `json:"own_networks"`
	Message     string   `json:"message"`
}

// MaintenanceSettings is the maintenance switch of the website.
type MaintenanceSettings struct {
	Enabled bool   `json:"enabled"`
	Message string `json:"message"`
}

// AccessSettings is the answer of getAccess and setAccess.
type AccessSettings struct {
	Protection  *PortalProtection   `json:"protection"`
	Maintenance MaintenanceSettings `json:"maintenance"`
}

func portalState(e *Entry, m *Maintenance) AccessSettings {
	out := AccessSettings{}
	if e != nil {
		paths := e.Protection.Paths
		if paths == nil {
			paths = []string{}
		}
		except := e.Protection.Except
		if except == nil {
			except = []string{}
		}
		addrs := e.Protection.Addresses
		if addrs == nil {
			addrs = []string{}
		}
		out.Protection = &PortalProtection{
			Scope:       e.Protection.Scope,
			Paths:       paths,
			Except:      except,
			Password:    e.Protection.Password,
			Addresses:   addrs,
			OwnNetworks: e.Protection.OwnNetworks,
			Message:     contractapi.Sanitize(e.Protection.Message, 300),
		}
	}
	if m != nil {
		out.Maintenance = MaintenanceSettings{Enabled: true, Message: contractapi.Sanitize(m.Message, 300)}
	}
	return out
}

func (a *Service) portalGet(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	integrationapi.WriteJSON(w, portalState(a.Lookup(c.Website), a.MaintenanceOf(c.Website)))
}

func (a *Service) portalSet(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	var req struct {
		Scope          string   `json:"scope"`
		Paths          []string `json:"paths"`
		Except         []string `json:"except"`
		Password       *string  `json:"password"`
		RemovePassword bool     `json:"remove_password"`
		Addresses      []string `json:"addresses"`
		OwnNetworks    bool     `json:"own_networks"`
		Message        string   `json:"message"`
		Reason         string   `json:"reason"`
	}
	if !integrationapi.ReadBody(w, r, &req) {
		return
	}
	if req.Reason != "" && !integrationapi.ReasonOK(req.Reason) {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	p := access.Protection{
		Website:     c.Website,
		Scope:       req.Scope,
		Paths:       req.Paths,
		Except:      req.Except,
		Addresses:   req.Addresses,
		OwnNetworks: req.OwnNetworks,
		Message:     req.Message,
	}
	e, err := a.SetAccess(ctx, c.Website, Change{Protection: p, Password: req.Password, RemovePassword: req.RemovePassword,
		Actor: contractapi.SetByIntegration, User: c.Actor})
	if err != nil {
		var fe *access.FieldError
		if errors.As(err, &fe) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", fe.Error())
			return
		}
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not update access protection.")
		return
	}
	integrationapi.WriteJSON(w, portalState(e, a.MaintenanceOf(c.Website)))
}

func (a *Service) portalRemove(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	if !c.CountChange() {
		return
	}
	if _, err := a.RemoveAccess(r.Context(), c.Website, contractapi.SetByIntegration, c.Actor); err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not remove access protection.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Service) portalMaintenance(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	var req struct {
		Enabled bool   `json:"enabled"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if !integrationapi.ReadBody(w, r, &req) {
		return
	}
	if req.Reason != "" && !integrationapi.ReasonOK(req.Reason) {
		integrationapi.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integrationapi.WithReason(r.Context(), req.Reason)
	m, err := a.SetMaintenance(ctx, c.Website, req.Enabled, req.Message, contractapi.SetByIntegration, c.Actor)
	if err != nil {
		var fe *access.FieldError
		if errors.As(err, &fe) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", fe.Error())
			return
		}
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not update maintenance mode.")
		return
	}
	if m == nil {
		integrationapi.WriteJSON(w, MaintenanceSettings{Enabled: false})
		return
	}
	integrationapi.WriteJSON(w, MaintenanceSettings{Enabled: true, Message: contractapi.Sanitize(m.Message, 300)})
}

var _ integrationapi.HasRoutes = (*Service)(nil)
