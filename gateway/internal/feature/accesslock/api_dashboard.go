package accesslock

import (
	"errors"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
)

var _ dashboard.HasRoutes = (*Service)(nil)

// DashboardRoutes are the operations of the access lock and the maintenance
// mode in the dashboard API.
func (a *Service) DashboardRoutes() []dashboard.Route {
	return []dashboard.Route{
		{Method: "GET", Path: "/websites/{website}/access", Operation: "getAccessProtection", Handler: a.dashboardGet},
		{Method: "PUT", Path: "/websites/{website}/access", Operation: "setAccessProtection", Handler: a.dashboardSet},
		{Method: "DELETE", Path: "/websites/{website}/access", Operation: "removeAccessProtection", Handler: a.dashboardRemove},
		{Method: "PUT", Path: "/websites/{website}/maintenance", Operation: "setMaintenance", Handler: a.dashboardMaintenance},
	}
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

// MaintenanceInput is the body of setMaintenance.
type MaintenanceInput struct {
	On      bool   `json:"on"`
	Message string `json:"message,omitempty"`
}

// AccessProtectionState is getAccessProtection, setAccessProtection and
// setMaintenance.
type AccessProtectionState struct {
	Website     string            `json:"website"`
	Protection  *AccessProtection `json:"protection"`
	Maintenance MaintenanceMode   `json:"maintenance"`
}

// AccessProtectionInput is the body of setAccessProtection.
type AccessProtectionInput struct {
	Scope          string   `json:"scope"`
	Paths          []string `json:"paths,omitempty"`
	Except         []string `json:"except,omitempty"`
	Password       *string  `json:"password,omitempty"`
	RemovePassword bool     `json:"remove_password,omitempty"`
	Addresses      []string `json:"addresses,omitempty"`
	OwnNetworks    bool     `json:"own_networks"`
	Message        string   `json:"message,omitempty"`
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func (a *Service) dashboardState(website string, e *Entry) AccessProtectionState {
	st := AccessProtectionState{Website: website}
	if m := a.MaintenanceOf(website); m != nil {
		st.Maintenance = MaintenanceMode{On: true, Message: m.Message, UpdatedAt: ts(m.UpdatedAt), Actor: m.Actor}
	}
	if e == nil {
		return st
	}
	p := e.Protection
	st.Protection = &AccessProtection{Scope: p.Scope, Paths: p.Paths, Except: p.Except, Password: p.Password, Addresses: p.Addresses,
		OwnNetworks: p.OwnNetworks, Message: p.Message, UpdatedAt: ts(e.UpdatedAt), Actor: e.Actor}
	return st
}

func (a *Service) dashboardGet(w http.ResponseWriter, _ *http.Request, c dashboard.Call) {
	dashboard.WriteJSON(w, http.StatusOK, a.dashboardState(c.Website.ID, a.Lookup(c.Website.ID)))
}

func (a *Service) dashboardMaintenance(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in MaintenanceInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	if _, err := a.SetMaintenance(r.Context(), c.Website.ID, in.On, in.Message, setByDashboard, c.User); err != nil {
		a.dashboardRefuse(w, err, "Nicht jede Anfrage dieser Website läuft durch Schild. Der Wartungsmodus würde nicht überall greifen.")
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, a.dashboardState(c.Website.ID, a.Lookup(c.Website.ID)))
}

func (a *Service) dashboardSet(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	var in AccessProtectionInput
	if !dashboard.Decode(w, r, &in) {
		return
	}
	e, err := a.SetAccess(r.Context(), c.Website.ID, Change{Protection: access.Protection{Scope: in.Scope, Paths: in.Paths, Except: in.Except,
		Addresses: in.Addresses, OwnNetworks: in.OwnNetworks, Message: in.Message},
		Password: in.Password, RemovePassword: in.RemovePassword, Actor: setByDashboard, User: c.User})
	if err != nil {
		a.dashboardRefuse(w, err, "Nicht jede Anfrage dieser Website läuft durch Schild. Der Passwortschutz würde nicht überall greifen.")
		return
	}
	dashboard.WriteJSON(w, http.StatusOK, a.dashboardState(c.Website.ID, e))
}

func (a *Service) dashboardRemove(w http.ResponseWriter, r *http.Request, c dashboard.Call) {
	if _, err := a.RemoveAccess(r.Context(), c.Website.ID, setByDashboard, c.User); err != nil {
		dashboard.Internal(w, a.core.Log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// dashboardRefuse answers a change that failed. notAll is the text for a
// website whose requests do not all pass this gateway.
func (a *Service) dashboardRefuse(w http.ResponseWriter, err error, notAll string) {
	var fe *access.FieldError
	switch {
	case errors.As(err, &fe) && fe.Field == "website":
		dashboard.WriteProblem(w, http.StatusConflict, "conflict", notAll, nil)
	case errors.As(err, &fe):
		dashboard.Invalid(w, fe.Error(), dashboard.FieldError{Pointer: "/" + fe.Field, Detail: fe.Msg})
	default:
		dashboard.Internal(w, a.core.Log, err)
	}
}
