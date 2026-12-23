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
// are no modules yet: the settings, the rule exceptions, the gate. TEMPORARY
// (RFC-0153, phase 4), as ForAgentAPI.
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
