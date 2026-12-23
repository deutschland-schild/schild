package for_integration_api

import (
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi"
)

// accessSettings is the answer of getAccess and setAccess.
type accessSettings struct {
	Protection  *portalAccessProtection `json:"protection"`
	Maintenance maintenanceSettings     `json:"maintenance"`
}

// portalAccessProtection is the protection of a website for a portal. It never holds
// a password.
type portalAccessProtection struct {
	Scope       string   `json:"scope"`
	Paths       []string `json:"paths"`
	Except      []string `json:"except"`
	Password    bool     `json:"password"`
	Addresses   []string `json:"addresses"`
	OwnNetworks bool     `json:"own_networks"`
	Message     string   `json:"message"`
}

// maintenanceSettings is the maintenance switch of the website.
type maintenanceSettings struct {
	Enabled bool   `json:"enabled"`
	Message string `json:"message"`
}

type accessLockEndpoints struct {
	accessLocks accesslock.AccessLocks
}

func Endpoints(accessLocks accesslock.AccessLocks) []integrationapi.Endpoint {
	e := &accessLockEndpoints{accessLocks: accessLocks}
	return []integrationapi.Endpoint{
		{Method: "GET", Path: "/access", Operation: "getAccess", Capability: contract.CapAccessWrite, Handler: e.get},
		{Method: "PUT", Path: "/access", Operation: "setAccess", Capability: contract.CapAccessWrite, Change: "access_lock.set", Handler: e.set},
		{Method: "DELETE", Path: "/access", Operation: "removeAccess", Capability: contract.CapAccessWrite, Change: "access_lock.remove", Handler: e.remove},
		{Method: "PUT", Path: "/maintenance", Operation: "setMaintenance", Capability: contract.CapAccessWrite, Change: "maintenance.set", Handler: e.setMaintenance},
	}
}

func (e *accessLockEndpoints) get(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	integrationapi.WriteJSON(w, accessSettingsOf(e.accessLocks.Lookup(c.Website), e.accessLocks.MaintenanceOf(c.Website)))
}

func (e *accessLockEndpoints) set(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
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
	protection := access.Protection{
		Website:     c.Website,
		Scope:       req.Scope,
		Paths:       req.Paths,
		Except:      req.Except,
		Addresses:   req.Addresses,
		OwnNetworks: req.OwnNetworks,
		Message:     req.Message,
	}
	stored, err := e.accessLocks.SetAccess(ctx, c.Website, accesslock.AccessLockChange{Protection: protection, Password: req.Password, RemovePassword: req.RemovePassword,
		Actor: contractapi.SetByIntegration, User: c.Actor})
	if err != nil {
		var fieldError *access.FieldError
		if errors.As(err, &fieldError) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", fieldError.Error())
			return
		}
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not update access protection.")
		return
	}
	integrationapi.WriteJSON(w, accessSettingsOf(stored, e.accessLocks.MaintenanceOf(c.Website)))
}

func (e *accessLockEndpoints) remove(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
	if !c.CountChange() {
		return
	}
	if _, err := e.accessLocks.RemoveAccess(r.Context(), c.Website, contractapi.SetByIntegration, c.Actor); err != nil {
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not remove access protection.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (e *accessLockEndpoints) setMaintenance(w http.ResponseWriter, r *http.Request, c integrationapi.Call) {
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
	maintenance, err := e.accessLocks.SetMaintenance(ctx, c.Website, req.Enabled, req.Message, contractapi.SetByIntegration, c.Actor)
	if err != nil {
		var fieldError *access.FieldError
		if errors.As(err, &fieldError) {
			integrationapi.Problem(w, http.StatusBadRequest, "invalid", fieldError.Error())
			return
		}
		integrationapi.Problem(w, http.StatusInternalServerError, "internal", "Could not update maintenance mode.")
		return
	}
	if maintenance == nil {
		integrationapi.WriteJSON(w, maintenanceSettings{Enabled: false})
		return
	}
	integrationapi.WriteJSON(w, maintenanceSettings{Enabled: true, Message: contractapi.Sanitize(maintenance.Message, 300)})
}

func accessSettingsOf(stored *accesslock.StoredAccessProtection, maintenance *accesslock.StoredMaintenance) accessSettings {
	view := accessSettings{}
	if stored != nil {
		paths := stored.Protection.Paths
		if paths == nil {
			paths = []string{}
		}
		except := stored.Protection.Except
		if except == nil {
			except = []string{}
		}
		addresses := stored.Protection.Addresses
		if addresses == nil {
			addresses = []string{}
		}
		view.Protection = &portalAccessProtection{
			Scope:       stored.Protection.Scope,
			Paths:       paths,
			Except:      except,
			Password:    stored.Protection.Password,
			Addresses:   addresses,
			OwnNetworks: stored.Protection.OwnNetworks,
			Message:     contractapi.Sanitize(stored.Protection.Message, 300),
		}
	}
	if maintenance != nil {
		view.Maintenance = maintenanceSettings{Enabled: true, Message: contractapi.Sanitize(maintenance.Message, 300)}
	}
	return view
}
