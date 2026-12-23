package integrationapi

import "net/http"

// ProvidesIntegrationEndpoints is a module with operations of the integration API.
type ProvidesIntegrationEndpoints interface {
	IntegrationEndpoints() []Endpoint
}

// Endpoint is an operation a module adds to the integration API. It is called
// with a session of one website. The API checks the session, its capability
// and its limits before it calls Handler, and gives a change its origin in the
// audit log.
type Endpoint struct {
	Method string
	// Path is the path below /integration/v0, as a pattern of http.ServeMux.
	Path string
	// Operation is the operationId of contracts/api/integration.openapi.yaml.
	Operation string
	// Capability is the one capability the session needs.
	Capability string
	// Change is the action of a change in contracts/audit-actions.json, empty
	// for an operation that only reads.
	Change  string
	Handler func(w http.ResponseWriter, r *http.Request, c Call)
}

// Call is who calls an operation, and for which website.
type Call struct {
	// Website is the website of the session. No other may be read or changed.
	Website string
	// Actor is the user of the portal, as the portal named it.
	Actor string
	// KeyID and KeyLabel name the portal key the session was opened with.
	KeyID, KeyLabel string
	// CountChange takes one change out of the budget of the website and of the
	// gateway. A handler calls it once the body is valid, before it changes
	// something. false: the budget is used up and the caller has been answered.
	CountChange func() bool
}
