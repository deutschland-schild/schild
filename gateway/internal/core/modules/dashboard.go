package modules

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// What the overview of the dashboard and the modules it describes know of each
// other. The routes a module adds to it are in feature/dashboard.

// HasGeoSource is the module with the geo database the overview describes.
type HasGeoSource interface {
	SourceInfo() GeoSource
}

// GeoSource is the geo source for the dashboard overview (Overview.geo_db). It
// never contains the token. The zero value: no database, and none is
// downloaded.
type GeoSource struct {
	Provider       string    // schild.yaml geo.provider
	Loaded         bool      // a database is in use
	Source         string    // description of the database in use
	BuiltAt        time.Time // build date of the database (oldest of a set)
	Databases      []string  // downloaded databases in use; empty while the bundled one is used
	OptionalFields []string  // paid-tier fields the databases provide
	Downloads      bool      // provider downloads (ipinfo, maxmind)
	RefreshedAt    time.Time // last successful download (zero: none yet)
	LastError      string    // Overview.geo_db.last_error code of the last failed download
	LastErrorAt    time.Time
}

// What the dashboard and the modules it changes something of know of each
// other. The routes a module adds lie in feature/dashboard.

// EditsAllowlist is the allowlist for those who change its entries in schild.db
// together with something else: the release of a client, the erasure of an
// address, the group of gateways.
type EditsAllowlist interface {
	Allowlist
	// NewEntry returns an entry for the own address ip with the level
	// AllowNoBlock, to be stored by the caller. ok is false when the allowlist
	// does not take it.
	NewEntry(ip netip.Addr, label, ttl string, now time.Time) (e *store.AllowEntry, ok bool)
	// Reload puts the entries in schild.db and schild.yaml in force.
	Reload(ctx context.Context) error
}

// Pages are the answers of the dashboard that the agent API and the integration
// API give too. They work with dashboard.enabled false as well.
type Pages interface {
	WebsiteList(now time.Time) websites.List
	// WebsiteDetail is false for a website this gateway does not have.
	WebsiteDetail(ctx context.Context, id string, now time.Time) (websites.Detail, bool)
	// SitesAffected are the websites a client touched in the 24 h up to t, nil for
	// none.
	SitesAffected(ctx context.Context, ip, site string, t time.Time) *websites.SitesAffected
	// AgentIncidentBlock is the timed block behind an incident, nil for none.
	AgentIncidentBlock(ctx context.Context, in *store.Incident) *contractapi.IncidentBlock
	// OverviewPage and FalsePositivesPage are encoded as they are.
	OverviewPage(ctx context.Context) any
	FalsePositivesPage(ctx context.Context, site string, from, to time.Time) (any, error)
}

// ForDashboard is what the app does for the dashboard in place of features that
// are no modules yet: the settings, the rule exceptions, the gate, the group of
// gateways. TEMPORARY (RFC-0153, phase 4), as ForAgentAPI.
type ForDashboard struct {
	// SetupCode is the code the first password needs. `schild dashboard` has it
	// too, also in a build without the dashboard.
	SetupCode *dashboard_access.SetupCodeState

	// Of the gate: whether it is in service, its mode, who sent a request, the
	// clients the operator released, and what it counted since the start.
	Ready       func() bool
	Mode        func() string
	ClientOf    func(r *http.Request) clientip.Result
	Releases    EditsReleasedClients
	Requests24h *stats.Rolling
	Latency     *stats.Latency
	// OwnAddress: nobody blocks this address (FEAT-10).
	OwnAddress func(ip netip.Addr) bool

	// ProxiesTooBroad: ingress.trusted_proxies is too broad, forwarding
	// headers are ignored (trusted_proxies_too_broad, FEAT-01).
	ProxiesTooBroad bool
	// ProxyMissing: a proxy in front is not trusted (trusted_proxies_missing,
	// FEAT-01).
	ProxyMissing func(time.Time) bool
	// SettingsDropped: settings stored by the dashboard did not fit
	// schild.yaml at start and are not applied (dashboard_settings_dropped,
	// FEAT-12).
	SettingsDropped func() bool

	// The settings the dashboard changes, each on top of schild.yaml.
	Apply              func(ctx context.Context, p SettingsPatch) (*config.Site, error)
	ApplyBehaviour     func(ctx context.Context, scenarios map[string]string, thresholds map[string]config.Thresholds, presetLimitModes map[string]string) (*config.Site, error)
	ApplyDistributed   func(ctx context.Context, detectors map[string]string, thresholds map[string]config.DetectorThresholds) (*config.Site, error)
	SetDashboardLimits func(ctx context.Context, limits []config.RateLimit) (*config.Site, error)
	DashboardLimits    func() []config.RateLimit
	InstalledAt        func(ctx context.Context) time.Time

	// The rule exceptions (ADR-0006). A refusal is an *ErrExceptionRefused.
	Exceptions      func(ctx context.Context) []contractapi.RuleException
	CreateException func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error)
	// RemoveException with rules takes only those out.
	RemoveException func(ctx context.Context, key string, rules []string) (bool, error)

	// The group of gateways (ADR-0010). All are nil without cluster.enabled.
	Group func() GroupStatus
	// MemberName is the name of this node in its group, "" before it is in one.
	// The dashboard shows it instead of node_name, which a deployment often sets
	// the same on every node.
	MemberName func() string
	// ClusterReasons are the baseline reasons that come from the group
	// (cluster_peers_unreachable, cluster_config_drift, cluster_clock_skew).
	ClusterReasons func() []string
	// Erased is told an address this node erased (Art. 17), so the group erases
	// it on every node. It answers with the nodes the erasure reached, within the
	// deadline of ctx and its own.
	Erased func(ctx context.Context, ip netip.Addr, keepIncidents bool) *ErasureNodes
}

// EditsReleasedClients are the released clients for those who change them in
// schild.db.
type EditsReleasedClients interface {
	ReleasedClients
	Add(ip netip.Addr, sources []string, until time.Time)
	// Load replaces them all.
	Load([]store.Exception)
}

// SettingsPatch is a partial update of the settings (updateSettings).
type SettingsPatch struct {
	Retention *RetentionPatch `json:"retention,omitempty"`
}

// RetentionPatch changes retention.
type RetentionPatch struct {
	RawIPDays     *int `json:"raw_ip_days,omitempty"`
	EventsDays    *int `json:"events_days,omitempty"`
	SummariesDays *int `json:"summaries_days,omitempty"`
}

// The group of gateways as the dashboard shows it (contracts/cluster.md). The
// gateways send each other GroupVitals in the same form.

// MaxGroupMembers bounds GroupStatus.Members.
const MaxGroupMembers = 64

// GroupStatus is the answer of getGroupStatus.
type GroupStatus struct {
	Mode        string         `json:"mode"` // single | group
	State       string         `json:"state,omitempty"`
	GeneratedAt string         `json:"generated_at,omitempty"`
	Group       string         `json:"group,omitempty"`
	Node        *GroupNode     `json:"node,omitempty"`
	Members     []GroupMember  `json:"members,omitempty"`
	Shared      *GroupShared   `json:"shared,omitempty"`
	Counters    *GroupCounters `json:"counters,omitempty"`
	Replaced    *int           `json:"replaced,omitempty"`
	Config      *GroupConfig   `json:"config,omitempty"`
}

// GroupNode is this node in its group.
type GroupNode struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// GroupMember is one member as this node sees it.
type GroupMember struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Role    string  `json:"role"`
	Address string  `json:"address,omitempty"`
	State   string  `json:"state"` // self | ok | unreachable | no_contact | removed
	LastOut *string `json:"last_out,omitempty"`
	LastIn  *string `json:"last_in,omitempty"`
	Behind  *int    `json:"behind,omitempty"`
	Version string  `json:"version,omitempty"`
	Config  string  `json:"config,omitempty"` // same | differs | unknown
	Error   string  `json:"error,omitempty"`
	// Vitals: gateways only, absent when the member said nothing lately.
	Vitals *GroupVitals `json:"vitals,omitempty"`
	// ClockSkewMS: gateways only: the member's clock minus this node's, as
	// of its last word; absent when it named no time lately.
	ClockSkewMS *int64 `json:"clock_skew_ms,omitempty"`
	// SharedState: gateways only: per class (blocks, settings, access,
	// logins) whether what is in force on the member is what is in force
	// on this node: same | differs | unknown.
	SharedState map[string]string `json:"shared_state,omitempty"`
}

// GroupVitals is how a gateway said it is doing: whether it takes traffic
// and the numbers of its last minute. The same object travels between the
// nodes (contracts/cluster.md section 14).
type GroupVitals struct {
	At              string   `json:"at"`
	Service         string   `json:"service"` // ready | draining | not_ready
	StartedAt       string   `json:"started_at,omitempty"`
	RequestsPerS    float64  `json:"requests_per_s"`
	StoppedShare    *float64 `json:"stopped_share"`
	LatencyP95MS    *float64 `json:"latency_p95_ms"`
	CPUUsage        *float64 `json:"cpu_usage"`
	MemoryUsedRatio *float64 `json:"memory_used_ratio"`
	DiskUsedRatio   *float64 `json:"disk_used_ratio"`
}

// GroupShared counts what this node holds of the group's state.
type GroupShared struct {
	Blocks   int `json:"blocks"`
	Settings int `json:"settings"`
	Access   int `json:"access"`
	Logins   int `json:"logins"`
}

// GroupCounters are the records of other nodes since the start.
type GroupCounters struct {
	Taken    uint64 `json:"taken"`
	Refused  uint64 `json:"refused"`
	Deferred uint64 `json:"deferred"`
	Unread   uint64 `json:"unread"`
}

// GroupConfig is the hint on config drift.
type GroupConfig struct {
	Version   string   `json:"version"`
	Differing []string `json:"differing"`
}

// ErasureNodes is how far an erasure got in the group.
type ErasureNodes struct {
	Reached []string `json:"reached"`
	Open    []string `json:"open"`
}
