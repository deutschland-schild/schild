package dashboard

import (
	"net/http"
	"net/netip"

	"github.com/deutschland-schild/schild/contract/websites"
)

// ProvidesDashboardEndpoints is a module with operations of the dashboard API.
type ProvidesDashboardEndpoints interface {
	DashboardEndpoints() []Endpoint
}

// Endpoint is an operation a module adds to the dashboard API. The API checks
// the login, the origin and the CSRF token before it calls Handler, and gives
// a change its origin in the audit log.
type Endpoint struct {
	Method string
	// Path is the path below /api/v0, as a pattern of http.ServeMux. With
	// {website} in it, the API answers 404 for a website this gateway does not
	// have.
	Path string
	// Operation is the operationId of contracts/api/client-dashboard.openapi.yaml.
	// A change is in contracts/audit-actions.json under this name.
	Operation string
	Handler   func(w http.ResponseWriter, r *http.Request, c Call)
}

// Call is who calls an operation, and for which website.
type Call struct {
	// Website is the {website} of the path, empty without one.
	Website websites.Website
	// User is the account of the dashboard.
	User string
	// IP is the address the call came from, Attribution how it is known
	// (clientip.Result, or localhost).
	IP          netip.Addr
	Attribution string
}
