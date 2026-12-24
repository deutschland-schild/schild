package modules

import (
	"context"
	"net/netip"
	"time"

	contractcluster "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// What the core still does for single features, because the job has no place of its
// own yet: the changes of the settings and the released clients. TEMPORARY (RFC-0153,
// phase 4): each struct leaves this file with its job.

// ForWAF is what the app does for the module schild.waf. TEMPORARY: until the
// log of config changes and the released clients have a place of their own.
type ForWAF struct {
	// SettingsChanged is called after a change of the settings of the rules.
	SettingsChanged func(ctx context.Context)
	// Released are the clients the operator released for a time.
	Released ReleasedClients
	// OnLocal is called with the text of rules.d after it changed.
	OnLocal func(text string)
	// ReloadShared calls Rules.ReloadShared, and again when the rules did not
	// build.
	ReloadShared func(ctx context.Context)
	Now          func() time.Time
}

// ForBehaviour is what the gate does for the module. TEMPORARY: until the
// releases are a part of the core of their own.
type ForBehaviour struct {
	Released ReleasedClients
	// SettingsChanged notes in the log of config changes that the module changed its
	// settings. The core asks the module for them.
	SettingsChanged func(ctx context.Context)
}

// ForHotPath is what the core keeps for the gate. TEMPORARY: until the summaries
// belong to a module, and the rules answer for themselves in a build without them (RFC-0174).
type ForHotPath struct {
	// RulesOff: the operator switched every rule repository off, in a build without the
	// module that has them.
	RulesOff func() bool
}

// ForCluster is what the core does for the group of gateways. TEMPORARY: until the
// released clients and the retention are modules, and every module shares and
// erases what is its own.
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

// ForAgentAPI is what the app does for the agent API in place of features that
// are no modules yet: the released clients. TEMPORARY (RFC-0153, phase 4).
type ForAgentAPI struct {
	// ConfigVersion is the hash of schild.yaml and rules.d as loaded.
	ConfigVersion func() string
	// Released: the operator released this client with an exception that runs.
	Released func(client netip.Addr) bool
}

// ForDashboard is what the app does for the dashboard in place of features that
// are no modules yet: the settings and the released clients. TEMPORARY
// (RFC-0153, phase 4), as ForAgentAPI.
type ForDashboard struct {
	// Releases are the clients the operator released.
	Releases EditsReleasedClients
	// SettingsDropped: settings stored by the dashboard did not fit
	// the configuration at start and are not applied (dashboard_settings_dropped,
	// FEAT-12).
	SettingsDropped func() bool

	// The settings the dashboard changes, each on top of schild.yaml.
	Apply       func(ctx context.Context, p SettingsPatch) (*config.Site, error)
	InstalledAt func(ctx context.Context) time.Time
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
