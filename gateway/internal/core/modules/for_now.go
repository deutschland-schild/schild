package modules

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	contractcluster "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/core/stats"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// What the core still does for single features, because the job has no place of its
// own yet: the rule exceptions, the changes of the settings, the released clients, the
// incidents and the state of the gate. TEMPORARY (RFC-0153, phase 4): each struct
// leaves this file with its job.

// ForWAF is what the app does for the module schild.waf. TEMPORARY: until the
// settings, the rule exceptions and the counters have a place of their own.
type ForWAF struct {
	// Config is the content of schild.yaml now, with the states single websites set.
	Config func() *config.Site
	// SettingsChanged is called after a change of the settings of the rules.
	SettingsChanged func(ctx context.Context)
	// Exceptions are the rule exceptions in force as SecLang (ADR-0006).
	Exceptions func() (string, error)
	// Mode is the mode the gate runs in.
	Mode func() string
	// Hits are the rule hits of the last 24 h by rule id and the requests of
	// that window.
	Hits func(now time.Time) (map[string]int64, int64)
	// Websites are the ids of the websites schild serves.
	Websites func() []string
	// OnLocal is called with the text of rules.d after it changed.
	OnLocal func(text string)
	// ReloadShared calls Rules.ReloadShared, and again when the rules did not
	// build.
	ReloadShared func(ctx context.Context)
	Now          func() time.Time
}

// ForBehaviour is what the gate does for the module. TEMPORARY: until the
// incidents and the releases are a part of the core of their own.
type ForBehaviour struct {
	Released ReleasedClients
	// Incident stores an incident in the background.
	Incident func(*store.Incident)
	// SettingsChanged notes in the log of config changes that the module changed its
	// settings. The core asks the module for them.
	SettingsChanged func(ctx context.Context)
}

// ForHotPath is what the core keeps for the gate. TEMPORARY: until the counters, the
// summaries and the released clients belong to modules, and the rules answer for
// themselves in a build without them (RFC-0174).
type ForHotPath struct {
	// Resolver tells the client of a request from the proxies in front.
	Resolver *clientip.Resolver
	// RulesOff: the operator switched every rule repository off, in a build without the
	// module that has them.
	RulesOff func() bool
	Counters *stats.Counters
	Released *released_clients.ReleasedClients
	// Summary counts a request in the summary of its hour, which has no addresses.
	Summary func(outcome, country string, t time.Time)
}

// ForCluster is what the core does for the group of gateways. TEMPORARY: until the events,
// the audit log, the rule exceptions, the released clients and the retention are modules,
// which share and erase what is theirs, and ask the group themselves who this gateway is.
type ForCluster struct {
	// SharedValues and SharedTables are what the core shares, said as a module says it.
	SharedValues func() []ValueForGroup
	SharedTables func() []TableForGroup
	// Retired are values an earlier build shared. This one neither hands them over nor
	// takes them.
	Retired map[string]bool
	// RetryRules builds the rules again when they did not build with what the group sent.
	// It is called before each look at the shared values.
	RetryRules func(ctx context.Context)
	// Ready: the gate is ready and this gateway is in service.
	Ready func() bool
	// Erase deletes what the core holds of a client that another gateway erased.
	Erase func(ctx context.Context, client netip.Addr, e *contractcluster.Erasure)
	// InstalledAt names the data directory by its first start, "" when unknown.
	InstalledAt func(ctx context.Context) string
	// StorageRoot is where Caddy keeps its certificates.
	StorageRoot func() string
	// LoadedConfig are schild.yaml and the rules of rules.d as they were loaded last.
	LoadedConfig func() (schildYAML []byte, localRules string)
	// EndProcess ends the process as SIGTERM does. It returns at once.
	EndProcess func()
	// NameGateway gives this gateway another name in its events and in the audit log than
	// node_name. Called in the Connect of the first config, before either is written.
	NameGateway func(name string)
}

// ValueForGroup is a cluster.SharedValue, which says what its fields mean.
type ValueForGroup struct {
	Key      string
	Depth    int
	NameItem func(item []byte) (name string, valid bool, err error)
	Whole    bool
	Take     func(ctx context.Context, old, value []byte) error
}

// TableForGroup is a cluster.SharedTable.
type TableForGroup struct {
	Class string
	Name  string
	Taken func(ctx context.Context)
}

// ForMonitoring is what the monitoring reads of the gate. TEMPORARY: until the evaluation
// slots belong to a module.
type ForMonitoring struct {
	// EvalSlots are the WAF evaluations that run and how many may.
	EvalSlots func() (used, most int64)
}

// ForAgentAPI is what the app does for the agent API in place of features that
// are no modules yet: the rule exceptions and the settings of the gate. TEMPORARY (RFC-0153, phase 4), as ForIntegrationAPI.
type ForAgentAPI struct {
	// Mode is the mode the gate runs in.
	Mode func() string
	// EvalLimits are the WAF evaluations at once and how long one waits for its
	// turn.
	EvalLimits func() (maxConcurrent int, queueWait time.Duration)
	// ConfigVersion is the hash of schild.yaml and rules.d as loaded.
	ConfigVersion func() string
	// OwnAddresses returns the test for clients nobody may block: true when the
	// key shares an address with the allowlist, a trusted proxy or this host. It
	// reads the addresses of this host once, so ask one test for many keys.
	OwnAddresses func() func(client netip.Prefix) bool
	// Released: the operator released this client with an exception that runs.
	Released func(client netip.Addr) bool
	// FlushIncidents stores the incidents that ForBehaviour.Incident queued, until
	// ctx ends.
	FlushIncidents func(ctx context.Context)
	Exceptions     AgentExceptions
}

// AgentExceptions are the rule exceptions (ADR-0006) as a token of the agent API
// reads and changes them.
type AgentExceptions struct {
	List   func(ctx context.Context) []contractapi.RuleException
	Create func(ctx context.Context, req contractapi.ExceptionRequest, tokenID, label string) (contractapi.RuleException, error)
	// Remove reports false for an unknown key or a rule the exception does
	// not hold. With rules it takes only those out (ADR-0006).
	Remove func(ctx context.Context, key string, rules []string, reason, tokenID, label string) (bool, error)
}

// ForIntegrationAPI is that part of Core.
type ForIntegrationAPI struct {
	Exceptions *ExceptionDeps
}

// ExceptionDeps are the rule exceptions, implemented by the app. Every call
// names the website of the session; the app answers and changes nothing of
// another website.
type ExceptionDeps struct {
	// List returns the exceptions of one website.
	List func(ctx context.Context, website string) []contractapi.RuleException
	// Create sets an exception as the portal key. It refuses with
	// integration.CodeExceptionCap when the website holds
	// integration.MaxExceptionsPerWebsite set through the integration API.
	Create func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error)
	// Remove takes out of an exception of the website the rules that were
	// set through the integration API. found is false for an unknown key and for a key
	// of another website; own is false for an exception that holds no such
	// rule.
	Remove func(ctx context.Context, website, key string, reason, keyID, label string) (found, own bool, err error)
}

// ErrExceptionRefused wraps the reason of a refused exception; the code is the
// problem code of the answer.
type ErrExceptionRefused struct {
	Code   string
	Status int
	Detail string
}

func (e *ErrExceptionRefused) Error() string { return e.Code + ": " + e.Detail }

// ForDashboard is what the app does for the dashboard in place of features that
// are no modules yet: the settings, the rule exceptions, the gate. TEMPORARY
// (RFC-0153, phase 4), as ForAgentAPI.
type ForDashboard struct {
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
	// the configuration at start and are not applied (dashboard_settings_dropped,
	// FEAT-12).
	SettingsDropped func() bool

	// The settings the dashboard changes, each on top of schild.yaml.
	Apply       func(ctx context.Context, p SettingsPatch) (*config.Site, error)
	InstalledAt func(ctx context.Context) time.Time

	// The rule exceptions (ADR-0006). A refusal is an *ErrExceptionRefused.
	Exceptions      func(ctx context.Context) []contractapi.RuleException
	CreateException func(ctx context.Context, req contractapi.ExceptionRequest) (contractapi.RuleException, error)
	// RemoveException with rules takes only those out.
	RemoveException func(ctx context.Context, key string, rules []string) (bool, error)
}

// SettingsPatch is a partial update of the settings (updateSettings).
type SettingsPatch struct {
	Retention *retention.RetentionRuntimeConfig `json:"retention,omitempty"`
}

// ReleasedClients are the clients the operator released for a time.
type ReleasedClients interface {
	// Has: ip is released from source ("behaviour", "ratelimit:contact").
	Has(ip netip.Addr, source string, now time.Time) bool
	// Any: at least one client is.
	Any() bool
}

// EditsReleasedClients are the released clients for those who change them in
// schild.db.
type EditsReleasedClients interface {
	ReleasedClients
	Add(ip netip.Addr, sources []string, until time.Time)
	// Load replaces them all.
	Load([]store.Exception)
}
