package hot_path

import (
	"net/netip"
	"time"
)

// RequestFacts is what the hot path knows of a request before anybody checks it. Only the
// hot path writes them: every stage gets a copy.
//
// A field that one feature fills begins with the name of that feature, here and in
// FinishedRequest.
type RequestFacts struct {
	// Start is when the request came. It is the time for every stage, so that all of them
	// decide about the same moment.
	Start time.Time
	// EventID is the number of the event of this request, whether one is written or not.
	EventID string
	// RequestID is the X-Request-Id of a trusted proxy, else EventID.
	RequestID string
	// Website is the name of the website, "" for a host that belongs to none.
	Website string
	// Mode is the mode of the gateway: decide.ModeObserve or decide.ModeAutoblock.
	Mode string

	// Client is the address of the client, not valid when nobody knows it.
	Client netip.Addr
	// ClientPort is known only for a client that connects without a proxy.
	ClientPort int
	// ClientAttribution says where the address comes from (events.Client).
	ClientAttribution string
	// ClientIsProxy: the address is one of the trusted proxies, so a block would lock out
	// everybody behind it. PeerIsProxy: the connection comes from one, so its headers about
	// TLS can be believed.
	ClientIsProxy, PeerIsProxy bool

	Geo       GeoFacts       // of the GeoStage
	Allowlist AllowlistFacts // of the AllowlistStage
}

// FromOwnAddress: the client is an own address of the operator or of the website.
func (f RequestFacts) FromOwnAddress() bool { return f.Allowlist.Level != "" }

// GeoFacts is the country and the network of an address.
type GeoFacts struct {
	Country string // ISO 3166-1 alpha-2, "ZZ" when unknown
	City    string
	ASN     uint32
	ASOrg   string
	// NetClass is the kind of the network, "unknown" when unknown.
	NetClass string
}

// UnknownGeoFacts is an address nothing is known of.
var UnknownGeoFacts = GeoFacts{Country: "ZZ", NetClass: "unknown"}

// AllowlistFacts says whether an address is an own one.
type AllowlistFacts struct {
	// Level is decide.AllowNoBlock or decide.AllowBypassWAF, "" for a foreign address.
	Level string
	// OfWebsite: it is an own address of the website alone, not of the operator.
	OfWebsite bool
}
