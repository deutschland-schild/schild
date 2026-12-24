package impl

import (
	"errors"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

// WebsiteAccess is getAccessProtection, setAccessProtection and
// setMaintenance.
type WebsiteAccess struct {
	Website     string            `json:"website"`
	Protection  *AccessProtection `json:"protection"`
	Maintenance MaintenanceMode   `json:"maintenance"`
}

// AccessProtection is the access lock of a website in the API (FEAT-09).
type AccessProtection struct {
	Scope       string   `json:"scope"`
	Paths       []string `json:"paths,omitempty"`
	Except      []string `json:"except,omitempty"`
	Password    bool     `json:"password"`
	Addresses   []string `json:"addresses,omitempty"`
	OwnNetworks bool     `json:"own_networks"`
	Message     string   `json:"message"`
	UpdatedAt   string   `json:"updated_at"`
	Actor       string   `json:"actor"`
}

// MaintenanceMode is the maintenance mode of a website in the API (FEAT-09).
type MaintenanceMode struct {
	On        bool   `json:"on"`
	Message   string `json:"message"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Actor     string `json:"actor,omitempty"`
}

// accessProtectionInput is the body of setAccessProtection.
type accessProtectionInput struct {
	Scope          string   `json:"scope"`
	Paths          []string `json:"paths,omitempty"`
	Except         []string `json:"except,omitempty"`
	Password       *string  `json:"password,omitempty"`
	RemovePassword bool     `json:"remove_password,omitempty"`
	Addresses      []string `json:"addresses,omitempty"`
	OwnNetworks    bool     `json:"own_networks"`
	Message        string   `json:"message,omitempty"`
}

// maintenanceInput is the body of setMaintenance.
type maintenanceInput struct {
	On      bool   `json:"on"`
	Message string `json:"message,omitempty"`
}

// setByDashboard is who made a change there, as the lock and the events name it.
const setByDashboard = "dashboard"

// DashboardEndpoints log the errors that are not the caller's.
func (a *AccessLockService) DashboardEndpoints() []dashboard.Endpoint {
	return []dashboard.Endpoint{
		{Method: "GET", Path: "/websites/{website}/access", Operation: "getAccessProtection", Handler: a.getAccessForDashboard},
		{Method: "PUT", Path: "/websites/{website}/access", Operation: "setAccessProtection", Handler: a.setAccessForDashboard},
		{Method: "DELETE", Path: "/websites/{website}/access", Operation: "removeAccessProtection", Handler: a.removeAccessForDashboard},
		{Method: "PUT", Path: "/websites/{website}/maintenance", Operation: "setMaintenance", Handler: a.setMaintenanceForDashboard},
	}
}

func (a *AccessLockService) getAccessForDashboard(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, a.websiteAccessOf(c.Website.ID, a.Lookup(c.Website.ID)))
}

func (a *AccessLockService) setAccessForDashboard(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in accessProtectionInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	stored, err := a.SetAccess(r.Context(), c.Website.ID, accesslock.AccessLockChange{Protection: access.Protection{Scope: in.Scope, Paths: in.Paths, Except: in.Except,
		Addresses: in.Addresses, OwnNetworks: in.OwnNetworks, Message: in.Message},
		Password: in.Password, RemovePassword: in.RemovePassword, Actor: setByDashboard, User: c.User})
	if err != nil {
		a.refuseForDashboard(w, err, "Nicht jede Anfrage dieser Website läuft durch Schild. Der Passwortschutz würde nicht überall greifen.")
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, a.websiteAccessOf(c.Website.ID, stored))
}

func (a *AccessLockService) removeAccessForDashboard(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	if _, err := a.RemoveAccess(r.Context(), c.Website.ID, setByDashboard, c.User); err != nil {
		dashboard.Internal(w, a.core.Log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *AccessLockService) setMaintenanceForDashboard(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in maintenanceInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if _, err := a.SetMaintenance(r.Context(), c.Website.ID, in.On, in.Message, setByDashboard, c.User); err != nil {
		a.refuseForDashboard(w, err, "Nicht jede Anfrage dieser Website läuft durch Schild. Der Wartungsmodus würde nicht überall greifen.")
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, a.websiteAccessOf(c.Website.ID, a.Lookup(c.Website.ID)))
}

// refuseForDashboard answers a change that failed. notAll is the text for a
// website whose requests do not all pass this gateway.
func (a *AccessLockService) refuseForDashboard(w http.ResponseWriter, err error, notAll string) {
	var fieldError *access.FieldError
	switch {
	case errors.As(err, &fieldError) && fieldError.Field == "website":
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", notAll, nil)
	case errors.As(err, &fieldError):
		dashboard.Invalid(w, fieldError.Error(), dashboard.FieldError{Pointer: "/" + fieldError.Field, Detail: fieldError.Msg})
	default:
		dashboard.Internal(w, a.core.Log, err)
	}
}

func (a *AccessLockService) websiteAccessOf(website string, stored *accesslock.StoredAccessProtection) WebsiteAccess {
	view := WebsiteAccess{Website: website}
	if maintenance := a.MaintenanceOf(website); maintenance != nil {
		view.Maintenance = MaintenanceMode{On: true, Message: maintenance.Message, UpdatedAt: formatTime(maintenance.UpdatedAt), Actor: maintenance.Actor}
	}
	if stored == nil {
		return view
	}
	protection := stored.Protection
	view.Protection = &AccessProtection{Scope: protection.Scope, Paths: protection.Paths, Except: protection.Except, Password: protection.Password, Addresses: protection.Addresses,
		OwnNetworks: protection.OwnNetworks, Message: protection.Message, UpdatedAt: formatTime(stored.UpdatedAt), Actor: stored.Actor}
	return view
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
