// Package config is what an operator can set for the monitoring: the JSON of the Caddy
// module schild.monitoring, its defaults and its checks. It imports nothing of the
// monitoring.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"regexp"
	"slices"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/size_settings"
)

// MonitoringConfig says what is counted and sampled, and how long it is kept (MVP-21, D33).
// Without settings the monitoring is on. In the Caddyfile it is the
// block monitoring of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.monitoring
//
// A change needs a restart: the files and tables have
// their sizes from these settings.
type MonitoringConfig struct {
	// Enabled false: no counters, no samples of the server, no metrics.db.
	Enabled *bool `json:"enabled" caddyfile:"switch"` // default true
	// Host false: only traffic and the process of schild, nothing from /proc and /sys.
	Host *bool `json:"host"` // default true
	// Mounts and Interfaces are the disks and network interfaces to show. Without them
	// the monitoring chooses.
	Mounts     []string       `json:"mounts,omitempty"`
	Interfaces []string       `json:"interfaces,omitempty"`
	Keep       KeepConfig     `json:"keep"`
	Requests   RequestsConfig `json:"requests"`
	Websites   WebsitesConfig `json:"websites"`
}

// KeepConfig is how long the numbers are kept, for each of the three fixed resolutions. A
// coarser one never covers less time than a finer one.
type KeepConfig struct {
	TenSeconds caddy.Duration `json:"ten_seconds"`
	Minute     caddy.Duration `json:"minute"`
	TenMinutes caddy.Duration `json:"ten_minutes"`
}

// RequestsConfig is the request ring: single requests in segments of 10 minutes (MVP-22,
// D35).
type RequestsConfig struct {
	Enabled *bool `json:"enabled" caddyfile:"switch"` // default: as the monitoring
	// Keep: storage.keep_raw_ips bounds it too, because the ring holds addresses (D66).
	Keep caddy.Duration `json:"keep"`
	// MaxSize: above it the oldest segments go first.
	MaxSize int64 `json:"max_size" caddyfile:"size"`
}

// WebsitesConfig bounds what is kept for each website in metrics.db.
type WebsitesConfig struct {
	// MaxTracked websites have numbers of their own, the others are summed up as _other.
	MaxTracked int `json:"max_tracked"`
	// TopLists is how long the top lists of a website are.
	TopLists string `json:"top_lists"`
	// TopListsActiveCap: only that many websites, the most active ones, have top lists. 0:
	// every one with numbers of its own.
	TopListsActiveCap int `json:"top_lists_active_cap"`
	// MaxSize: above it the oldest buckets of metrics.db go. 0: the size follows from the
	// other settings.
	MaxSize int64 `json:"max_size" caddyfile:"size"`
}

// Values for WebsitesConfig.TopLists.
const (
	TopListsFull  = "full"
	TopListsSmall = "small"
	TopListsOff   = "off"
)

// Defaults of what is not set, and the most websites with numbers of their own.
const (
	DefaultKeepTenSeconds  = caddy.Duration(6 * time.Hour)
	DefaultKeepMinute      = caddy.Duration(48 * time.Hour)
	DefaultKeepTenMinutes  = caddy.Duration(14 * duration_settings.Day)
	defaultRequestsKeep    = caddy.Duration(30 * duration_settings.Day) // D66: storage.keep_raw_ips decides
	defaultRequestsMaxSize = 512 * size_settings.MiB
	DefaultMaxTracked      = 32
	MaxMaxTracked          = 4096
)

// On reports whether the monitoring runs.
func (m *MonitoringConfig) On() bool { return m.Enabled == nil || *m.Enabled }

// HostOn reports whether the files of the server (/proc, /sys) are read.
func (m *MonitoringConfig) HostOn() bool { return m.On() && (m.Host == nil || *m.Host) }

// RequestsOn reports whether the request ring runs.
func (m *MonitoringConfig) RequestsOn() bool {
	return m.On() && (m.Requests.Enabled == nil || *m.Requests.Enabled)
}

// SetDefaults fills in what is not set.
func (m *MonitoringConfig) SetDefaults() {
	on := true
	if m.Enabled == nil {
		m.Enabled = &on
	}
	if m.Host == nil {
		m.Host = &on
	}
	config_defaults.SetIfZero(&m.Keep.TenSeconds, DefaultKeepTenSeconds)
	config_defaults.SetIfZero(&m.Keep.Minute, DefaultKeepMinute)
	config_defaults.SetIfZero(&m.Keep.TenMinutes, DefaultKeepTenMinutes)
	config_defaults.SetIfZero(&m.Requests.Keep, defaultRequestsKeep)
	config_defaults.SetIfZero(&m.Requests.MaxSize, defaultRequestsMaxSize)
	config_defaults.SetIfZero(&m.Websites.MaxTracked, DefaultMaxTracked)
	config_defaults.SetIfZero(&m.Websites.TopLists, TopListsFull)
}

// Check refuses settings that no monitoring can run with. Call it after SetDefaults.
func (m *MonitoringConfig) Check() error {
	if err := m.checkLimits(); err != nil {
		return err
	}
	k := m.Keep
	if k.TenSeconds > k.Minute || k.Minute > k.TenMinutes {
		return invalid("keep", "ten_seconds <= minute <= ten_minutes required")
	}
	if e := m.Requests.Enabled; e != nil && *e && !m.On() {
		return contract.Errf(contract.CodeConfig, "monitoring.requests needs monitoring, which is off")
	}
	if m.Websites.TopListsActiveCap > m.Websites.MaxTracked {
		return contract.Errf(contract.CodeConfig, "monitoring.websites.top_lists_active_cap must not exceed max_tracked")
	}
	return nil
}

// checkLimits checks each value on its own, also those of a part that is switched off.
func (m *MonitoringConfig) checkLimits() error {
	for _, n := range []struct {
		key             string
		value, min, max int
	}{
		{"websites.max_tracked", m.Websites.MaxTracked, 1, MaxMaxTracked},
		{"websites.top_lists_active_cap", m.Websites.TopListsActiveCap, 0, MaxMaxTracked},
	} {
		if n.value < n.min || n.value > n.max {
			return invalid(n.key, "%d is not between %d and %d", n.value, n.min, n.max)
		}
	}
	for _, k := range []struct {
		key               string
		set               caddy.Duration
		unit, least, most time.Duration
	}{
		{"keep.ten_seconds", m.Keep.TenSeconds, time.Hour, time.Hour, duration_settings.Day},
		{"keep.minute", m.Keep.Minute, time.Hour, 6 * time.Hour, 7 * duration_settings.Day},
		{"keep.ten_minutes", m.Keep.TenMinutes, duration_settings.Day, duration_settings.Day, 90 * duration_settings.Day},
		{"requests.keep", m.Requests.Keep, time.Hour, time.Hour, 30 * duration_settings.Day},
	} {
		if err := duration_settings.Check(k.set, k.unit, k.least, k.most); err != nil {
			return invalid(k.key, "%v", err)
		}
	}
	if err := size_settings.Check(m.Requests.MaxSize, 16e6, 4*size_settings.GiB); err != nil {
		return invalid("requests.max_size", "%v", err)
	}
	if err := size_settings.Check(m.Websites.MaxSize, 0, 64*size_settings.GiB); err != nil {
		return invalid("websites.max_size", "%v", err)
	}
	if t := m.Websites.TopLists; !slices.Contains([]string{TopListsFull, TopListsSmall, TopListsOff}, t) {
		return invalid("websites.top_lists", "%q is not full, small or off", t)
	}
	if err := checkNames("mounts", m.Mounts, absolutePath, "an absolute path of letters, digits and ._/-"); err != nil {
		return err
	}
	return checkNames("interfaces", m.Interfaces, interfaceName, "the name of a network interface")
}

var (
	absolutePath  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,511}$`)
	interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)
)

// checkNames refuses an empty list: it reads like "none", and the monitoring would choose.
func checkNames(key string, names []string, valid *regexp.Regexp, what string) error {
	if names != nil && len(names) == 0 {
		return invalid(key, "the list is empty: leave the key out, and the monitoring chooses")
	}
	if len(names) > 16 {
		return invalid(key, "more than 16")
	}
	for i, name := range names {
		if !valid.MatchString(name) {
			return invalid(key, "%q is not %s", name, what)
		}
		if slices.Contains(names[:i], name) {
			return invalid(key, "%q is twice in the list", name)
		}
	}
	return nil
}

// ChangedKeys are the keys of the settings that differ in next, by what they do: a default
// written out is no change. Call it after SetDefaults.
func (m *MonitoringConfig) ChangedKeys(next *MonitoringConfig) (keys []string) {
	for _, k := range []struct {
		key  string
		same bool
	}{
		{"enabled", m.On() == next.On()},
		{"host", (m.Host == nil || *m.Host) == (next.Host == nil || *next.Host)},
		{"interfaces", slices.Equal(m.Interfaces, next.Interfaces)},
		{"keep.minute", m.Keep.Minute == next.Keep.Minute},
		{"keep.ten_minutes", m.Keep.TenMinutes == next.Keep.TenMinutes},
		{"keep.ten_seconds", m.Keep.TenSeconds == next.Keep.TenSeconds},
		{"mounts", slices.Equal(m.Mounts, next.Mounts)},
		{"requests.enabled", (m.Requests.Enabled == nil || *m.Requests.Enabled) == (next.Requests.Enabled == nil || *next.Requests.Enabled)},
		{"requests.keep", m.Requests.Keep == next.Requests.Keep},
		{"requests.max_size", m.Requests.MaxSize == next.Requests.MaxSize},
		{"websites.max_size", m.Websites.MaxSize == next.Websites.MaxSize},
		{"websites.max_tracked", m.Websites.MaxTracked == next.Websites.MaxTracked},
		{"websites.top_lists", m.Websites.TopLists == next.Websites.TopLists},
		{"websites.top_lists_active_cap", m.Websites.TopListsActiveCap == next.Websites.TopListsActiveCap},
	} {
		if !k.same {
			keys = append(keys, "monitoring."+k.key)
		}
	}
	return keys
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "monitoring."+key+": "+format, args...)
}
