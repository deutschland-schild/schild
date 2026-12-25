package integrationapi

import (
	"net/http"

	"github.com/deutschland-schild/schild/contract/netclass"
)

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
	// Capability is the one capability the session needs. AnyOf takes its place where one
	// of several is enough.
	Capability string
	AnyOf      []string
	// Change is the action of a change in contracts/audit-actions.json, empty
	// for an operation that only reads.
	Change  string
	Handler func(w http.ResponseWriter, r *http.Request, c Call)
}

// Client of an event or a block. Address is set only in a session with addresses full,
// and only while the gateway still keeps it (retention.raw_ip_days).
type Client struct {
	Network   string         `json:"network,omitempty"`
	Pseudonym string         `json:"pseudonym,omitempty"`
	Address   string         `json:"address,omitempty"`
	Country   string         `json:"country,omitempty"`
	ASN       uint32         `json:"asn,omitempty"`
	ASOrg     string         `json:"as_org,omitempty"`
	NetClass  netclass.Class `json:"net_class,omitzero"`
}

// Call is who calls an operation, and for which website.
type Call struct {
	// Website is the website of the session. No other may be read or changed.
	Website string
	// Actor is the user of the portal, as the portal named it.
	Actor string
	// KeyID and KeyLabel name the portal key the session was opened with.
	KeyID, KeyLabel string
	// SeeClient is what the session may see of the address of a client. FullAddresses: that
	// is the address itself.
	SeeClient     func(address string) Client
	FullAddresses bool
	// CountChange takes one change out of the budget of the website and of the
	// gateway. A handler calls it once the body is valid, before it changes
	// something. false: the budget is used up and the caller has been answered.
	CountChange func() bool
}
