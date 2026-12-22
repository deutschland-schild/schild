package modules

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What the gate, the APIs and the app know of the module with the behaviour
// rules, the rate limits and the blocks of clients (FEAT-04 to FEAT-06).
//
// The gate meets it three times in a request: before the WAF, when the body is
// read, and when the request is over. What the module has to remember between
// these lies in the WatchedRequest, not in the gate.

// Behaviour is the module as the gate asks it.
type Behaviour interface {
	// Check looks for a block of the client and takes the request into the rate
	// limits. Without a Refusal the request goes on, and the module wants to
	// hear of it through the WatchedRequest. The gate asks only for a client
	// whose address it knows.
	Check(r *http.Request, q BehaviourRequest) (WatchedRequest, *Refusal)
}

// BehaviourRequest is what the gate knows of a request before the WAF.
type BehaviourRequest struct {
	GuardRequest
	// OwnOfWebsite: the client is an own IP of the website alone. Blocks set by
	// hand for the whole gateway still hold for it.
	OwnOfWebsite bool
	// Attribution says where the address comes from (events.Client).
	Attribution string
	Geo         GeoInfo
	// ClientIsProxy: the address is one of the trusted proxies, so a block would
	// lock out everybody behind it. PeerIsProxy: the connection comes from one,
	// so its headers about TLS can be believed.
	ClientIsProxy, PeerIsProxy bool
	// FalseBot: the User-Agent names a bot whose addresses do not include this
	// one.
	FalseBot bool
}

// WatchedRequest is a request that Check let pass.
type WatchedRequest interface {
	// OverObservedLimit: a rate limit is exceeded that only observes.
	OverObservedLimit() bool
	// Inspected is asked when the rules of the WAF let the request pass and
	// before it goes to the website: only now the user name of a login is known.
	Inspected(r *http.Request, found Inspection) *Refusal
	// Done tells how the request ended. The gate does not call it after a
	// Refusal.
	Done(end RequestEnd)
}

// Inspection is what the WAF found in a request.
type Inspection struct {
	// Body opens the body from its start; nil: the request has none.
	Body func() (io.Reader, error)
	// Rules are the rules that matched and count against the client, Params the
	// names of the parameters of such a request.
	Rules  []int
	Params []string
}

// RequestEnd is how a request ended.
type RequestEnd struct {
	Time time.Time
	// Forwarded: the website answered, with this status and these headers.
	Forwarded bool
	Status    int
	Header    http.Header
	// Rules as in Inspection, also of a request that the WAF blocked.
	Rules []int
}

// Refusal is how a module stops a request. The gate does the rest: the body,
// the log, the counters.
type Refusal struct {
	// Reason names the cause as a source of the decision:
	// "behaviour:login_bruteforce", "ratelimit:contact".
	Reason string
	// Incident is the number on the page, "" for none.
	Incident string
	// Write writes the page and returns its status.
	Write func(w http.ResponseWriter, r *http.Request) int
}

// TakesSettings is a module that prepares the settings instead of reading
// SchildCore.Config at each use.
type TakesSettings interface {
	// UseSettings is called with the settings of the config before the module
	// gets its first request, and after each change in the dashboard. All
	// modules of the config are there to be found by then.
	UseSettings(ctx context.Context, s Settings)
}

// Settings are the settings in force, and what is no part of schild.yaml.
type Settings struct {
	*config.Site
	// DashboardLimits are those of Behaviour.RateLimits made in the dashboard.
	DashboardLimits []config.RateLimit
	// InstalledAt is the first start of the data directory, zero when unknown.
	InstalledAt time.Time
}

// ReleasedClients are the clients the operator released for a time.
type ReleasedClients interface {
	// Has: ip is released from source ("behaviour", "ratelimit:contact").
	Has(ip netip.Addr, source string, now time.Time) bool
	// Any: at least one client is.
	Any() bool
}

// Block is a block of a client that runs.
type Block struct {
	// Key is the client: an IPv4 address or an IPv6 /64.
	Key netip.Prefix
	// Scenario is the scenario that set it, or BlockByAgent with the id of the
	// token, or BlockByHand.
	Scenario     string
	Since, Until time.Time
	// Level is the step of the ladder, NetClass the kind of network whose ladder
	// it is, Duration the length of the whole block.
	Level    int
	NetClass string
	Duration time.Duration
	Incident string
	EventID  string
	// Persisted: it is kept over a restart.
	Persisted bool
	// Taken: another gateway of the group decided it.
	Taken bool
	// Node is the gateway of the group that decided it as the group knows it, ""
	// without a group; OnThisNode: it is this one. Blocks.Running fills them.
	Node       string
	OnThisNode bool
}

// The Scenario of a block no scenario set.
const (
	BlockByAgent = "agent:" // and the id of its token
	BlockByHand  = "dashboard"
)

// Source is the block as a source of a decision.
func (b Block) Source() string { return BlockSource(b.Scenario) }

// BlockSource is Block.Source for the scenario of a block.
func BlockSource(scenario string) string {
	if BlockIsManual(scenario) {
		return scenario
	}
	return "behaviour:" + scenario
}

// BlockIsManual: a person or an agent set the block, not a scenario.
func BlockIsManual(scenario string) bool {
	return strings.HasPrefix(scenario, BlockByAgent) || scenario == BlockByHand
}

// Blocks are the blocks of clients as the dashboard and the agent API see and
// change them. On a gateway of a group every change is one for the group.
//
// The calls that end blocks take a function that stores the decision (audit
// entry, lifts for the group) and run it while no other block of the client can
// start, so that the store and the running blocks say the same. Its error is
// theirs, and the blocks stay then.
type Blocks interface {
	// Running returns every block that runs here, newest first.
	Running() []Block
	RunningFor(client netip.Addr) (Block, bool)
	// Set starts a block with a new incident number. created is false when one
	// of the client runs already: b is that one then, and it stays as it is.
	Set(q NewBlock) (b Block, created bool)
	// OfIncident returns the client of a block, invalid when none is known. live:
	// it runs here or the group holds it.
	OfIncident(incident string) (client netip.Addr, live bool)
	// Lift ends one block. lifted: it ran here or the group held it. store may be
	// nil when the lift is stored already.
	Lift(incident string, store func() error) (lifted bool, err error)
	// LiftWithOthers runs store with the incidents of all blocks of the client
	// that has the block of incident, and ends the others; the one named ends
	// with Lift. address is the one stored with the incident, "" for none.
	LiftWithOthers(incident, address string, store func(incidents []string) error) error
	// Release ends all blocks of a client and forgets what was counted against
	// it. store gets the incidents; ended is the number that ran here. The
	// client is released even when store fails.
	Release(client netip.Addr, store func(ended int, incidents []string) error) error
	// Erase forgets the client (Art. 17 GDPR). store gets the incidents the group
	// has to lift.
	Erase(client netip.Addr, store func(incidents []string) error) error
}

// EndsBlocks is the same module for the allowlist: an address that becomes an
// own one must not stay blocked.
type EndsBlocks interface {
	// EndBlocksOf ends the running blocks of the clients own is true for.
	EndBlocksOf(own func(netip.Addr) bool)
}

// NewBlock is a block a person or an agent sets.
type NewBlock struct {
	Client netip.Addr
	// By is BlockByHand or BlockByAgent with the id of the token.
	By       string
	NetClass string
	Duration time.Duration
	EventID  string
	Time     time.Time
}

// BlockKey is the client addr belongs to (Block.Key), invalid for an invalid
// address.
func BlockKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p
}

// WebsiteBlocks are the blocks for one website, set by its owner through the
// integration API. Every call names the website, and nothing of another one is
// seen or changed.
type WebsiteBlocks interface {
	BlocksOfWebsite(ctx context.Context, website string) []WebsiteBlock
	// AddWebsiteBlock stores b for d from now on, and returns it with its id and
	// its times. ErrTooManyBlocks: the website has the most it may have.
	AddWebsiteBlock(ctx context.Context, b WebsiteBlock, d time.Duration) (WebsiteBlock, error)
	// RemoveWebsiteBlock: own is false for a block that was not set through the
	// integration API. It stays.
	RemoveWebsiteBlock(ctx context.Context, website, id string) (found, own bool, err error)
	// ReleaseIncident lifts the block of a client that a scenario set because of
	// a request to website. released is false for any other block.
	ReleaseIncident(ctx context.Context, website, incident string) (found, released bool, err error)
}

// ErrTooManyBlocks refuses a further block for a website.
var ErrTooManyBlocks = errors.New("website holds the maximum number of manual blocks")

// WebsiteBlock is a block of an address or a network for one website. It is
// stored in this form.
type WebsiteBlock struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Reason     string    `json:"reason"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

// Expired reports whether the block is over at now.
func (b WebsiteBlock) Expired(now time.Time) bool {
	return !b.Until.IsZero() && !now.Before(b.Until)
}

// BehaviourRules are the scenarios, rate limits and waves as the dashboard
// shows them. TEMPORARY: until the module brings its own routes to the
// dashboard, like the other modules.
type BehaviourRules interface {
	Rules() RulesInForce
	// ReleasedSince: the operator released the client after t.
	ReleasedSince(client netip.Addr, t time.Time) bool
	// Wave returns a wave this gateway remembers. EndWave ends its response;
	// active is false when none ran.
	Wave(id string) (Wave, bool)
	EndWave(id string) (w Wave, known, active bool)
	// TryLimit counts what a limit would have done to past requests.
	TryLimit(l config.RateLimit) (LimitTrial, error)
}

// LimitTrial runs the requests through the limit and returns how many it is
// about, how many were over it, and from how many clients.
type LimitTrial func(requests func(yield func(t time.Time, ip netip.Addr, method, host, path string) bool)) (matching, over, clients int)

// RulesInForce are the settings that act now, with the counts of the last 24
// hours.
type RulesInForce struct {
	// LearningUntil: until then the scenarios only observe. Zero: the first start
	// is unknown, and they go on learning.
	LearningUntil time.Time
	Scenarios     []ScenarioInForce
	Limits        []LimitInForce
	Detectors     []DetectorInForce
}

// ScenarioInForce is a scenario. EffectiveMode differs from Mode while the
// gateway only observes.
type ScenarioInForce struct {
	ID, Mode, EffectiveMode         string
	Thresholds, Defaults            config.Thresholds
	Hits, WouldBlock, BlocksRunning int
}

// LimitInForce is a rate limit.
type LimitInForce struct {
	config.RateLimit
	Source      string // preset, config or dashboard
	Preset      string
	Recommended string // the mode the preset recommends
	// Matched are the requests it is about, Exceeded those over it, Clients who
	// sent these.
	Matched, Exceeded, Clients int
}

// DetectorInForce is a detector of distributed attacks.
type DetectorInForce struct {
	ID, Mode, EffectiveMode string
	Thresholds, Defaults    config.DetectorThresholds
	Waves                   int
}

// Wave is a distributed attack that was detected (FEAT-06).
type Wave struct {
	ID, Detector, Host, Route, Response string
	Mode, Action, Reason                string
	Started, Until, Ended               time.Time
	EndReason                           string
	Senders, Count, Threshold, WindowS  int
	Baseline                            float64
	Fingerprint, FPKind                 string
	UserAgents                          int
	RequestSig                          string
	WAFRules                            []int
	// Stopped are the requests the response stopped.
	Stopped  int
	Incident string
}

// Active reports whether the response is enforced at t.
func (w *Wave) Active(t time.Time) bool {
	return w.Action == config.DistributedRespond && w.Ended.IsZero() && t.Before(w.Until)
}

// ForBehaviour is what the gate does for the module. TEMPORARY: until the
// incidents and the releases are a part of the core of their own.
type ForBehaviour struct {
	Released ReleasedClients
	// Incident stores an incident in the background.
	Incident func(*store.Incident)
}
