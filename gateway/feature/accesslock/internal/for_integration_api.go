package internal

import (
	"errors"
	"net/http"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	contract "github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal/access_page"
	"github.com/deutschland-schild/schild/gateway/feature/integration_api"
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

func (a *AccessLockService) IntegrationEndpoints() []integration_api.Endpoint {
	return []integration_api.Endpoint{
		{Method: "GET", Path: "/access", Operation: "getAccess", Capability: contract.CapAccessWrite, Handler: a.getAccessForPortal},
		{Method: "PUT", Path: "/access", Operation: "setAccess", Capability: contract.CapAccessWrite, Change: "access_lock.set", Handler: a.setAccessForPortal},
		{Method: "DELETE", Path: "/access", Operation: "removeAccess", Capability: contract.CapAccessWrite, Change: "access_lock.remove", Handler: a.removeAccessForPortal},
		{Method: "PUT", Path: "/maintenance", Operation: "setMaintenance", Capability: contract.CapAccessWrite, Change: "maintenance.set", Handler: a.setMaintenanceForPortal},
	}
}

func (a *AccessLockService) getAccessForPortal(w http.ResponseWriter, r *http.Request, c integration_api.Call) {
	integration_api.WriteJSON(w, accessSettingsOf(a.Lookup(c.Website), a.MaintenanceOf(c.Website)))
}

func (a *AccessLockService) setAccessForPortal(w http.ResponseWriter, r *http.Request, c integration_api.Call) {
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
	if !integration_api.ReadBody(w, r, &req) {
		return
	}
	if req.Reason != "" && !integration_api.ReasonOK(req.Reason) {
		integration_api.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integration_api.WithReason(r.Context(), req.Reason)
	protection := access.Protection{
		Website:     c.Website,
		Scope:       req.Scope,
		Paths:       req.Paths,
		Except:      req.Except,
		Addresses:   req.Addresses,
		OwnNetworks: req.OwnNetworks,
		Message:     req.Message,
	}
	stored, err := a.SetAccess(ctx, c.Website, AccessLockChange{Protection: protection, Password: req.Password, RemovePassword: req.RemovePassword,
		Actor: author.Integration, User: c.Actor})
	if err != nil {
		var fieldError *access.FieldError
		if errors.As(err, &fieldError) {
			integration_api.Problem(w, http.StatusBadRequest, "invalid", fieldError.Error())
			return
		}
		integration_api.Problem(w, http.StatusInternalServerError, "internal", "Could not update access protection.")
		return
	}
	integration_api.WriteJSON(w, accessSettingsOf(stored, a.MaintenanceOf(c.Website)))
}

func (a *AccessLockService) removeAccessForPortal(w http.ResponseWriter, r *http.Request, c integration_api.Call) {
	if !c.CountChange() {
		return
	}
	if _, err := a.RemoveAccess(r.Context(), c.Website, author.Integration, c.Actor); err != nil {
		integration_api.Problem(w, http.StatusInternalServerError, "internal", "Could not remove access protection.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *AccessLockService) setMaintenanceForPortal(w http.ResponseWriter, r *http.Request, c integration_api.Call) {
	var req struct {
		Enabled bool   `json:"enabled"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if !integration_api.ReadBody(w, r, &req) {
		return
	}
	if req.Reason != "" && !integration_api.ReasonOK(req.Reason) {
		integration_api.Problem(w, http.StatusBadRequest, "invalid", "reason must be 1 to 300 bytes without control characters.")
		return
	}
	if !c.CountChange() {
		return
	}
	ctx := integration_api.WithReason(r.Context(), req.Reason)
	maintenance, err := a.SetMaintenance(ctx, c.Website, req.Enabled, req.Message, author.Integration, c.Actor)
	if err != nil {
		var fieldError *access.FieldError
		if errors.As(err, &fieldError) {
			integration_api.Problem(w, http.StatusBadRequest, "invalid", fieldError.Error())
			return
		}
		integration_api.Problem(w, http.StatusInternalServerError, "internal", "Could not update maintenance mode.")
		return
	}
	if maintenance == nil {
		integration_api.WriteJSON(w, maintenanceSettings{Enabled: false})
		return
	}
	integration_api.WriteJSON(w, maintenanceSettings{Enabled: true, Message: contractapi.Sanitize(maintenance.Message, 300)})
}

func accessSettingsOf(stored *access_page.StoredAccessProtection, maintenance *StoredMaintenance) accessSettings {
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
