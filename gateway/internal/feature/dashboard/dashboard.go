// Package dashboard is the contract of the dashboard API for the modules that
// add to it (RFC-0153). The API itself lies in impl, its pages in webui.
package dashboard

import (
	"context"
	"net/http"
	"net/netip"

	"github.com/deutschland-schild/schild/contract/websites"
)

// HasRoutes is a module with operations of the dashboard API.
type HasRoutes interface {
	DashboardRoutes() []Route
}

// Route is an operation a module adds to the dashboard API. The API checks
// the login, the origin and the CSRF token before it calls Handler, and gives
// a change its origin in the audit log.
type Route struct {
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

// HasServers is the module that knows the servers of the operator.
type HasServers interface {
	// ServersSummary is the Server card of the overview, nil for none.
	ServersSummary(ctx context.Context) *ServersSummary
}

// ServersSummary is Overview.servers (contracts v0.3, host-check.md).
type ServersSummary struct {
	Hosts         int64          `json:"hosts"`
	Findings      SeverityCounts `json:"findings"`
	Silent        int64          `json:"silent"`
	Unreadable    int64          `json:"unreadable"`
	PendingAgents *int64         `json:"pending_agents,omitempty"`
}

// SeverityCounts counts open findings by severity (contracts v0.3).
type SeverityCounts struct {
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
	Medium   int64 `json:"medium"`
	Low      int64 `json:"low"`
	Info     int64 `json:"info"`
}
