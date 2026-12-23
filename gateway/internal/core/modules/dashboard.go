package modules

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// What the dashboard and the modules it changes something of know of each
// other. The routes a module adds lie in feature/dashboard.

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
