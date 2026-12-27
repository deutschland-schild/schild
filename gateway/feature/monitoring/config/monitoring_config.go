// Package config is what an operator can set for the monitoring: the JSON of the Caddy
// module schild.monitoring, its defaults and its checks. It imports nothing of the
// monitoring.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"regexp"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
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
	TenSecondsHours int `json:"ten_seconds_hours"`
	MinuteHours     int `json:"minute_hours"`
	TenMinuteDays   int `json:"ten_minute_days"`
}

// RequestsConfig is the request ring: single requests in segments of 10 minutes (MVP-22,
// D35).
type RequestsConfig struct {
	Enabled *bool `json:"enabled" caddyfile:"switch"` // default: as the monitoring
	// KeepHours: retention.raw_ip_days bounds it too, because the ring holds addresses (D66).
	KeepHours int `json:"keep_hours"`
	// MaxSizeMB: above it the oldest segments go first.
	MaxSizeMB int `json:"max_size_mb"`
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
	// MaxSizeMB: above it the oldest buckets of metrics.db go. 0: the size follows from the
	// other settings.
	MaxSizeMB int `json:"max_size_mb"`
}

// Values for WebsitesConfig.TopLists.
const (
	TopListsFull  = "full"
	TopListsSmall = "small"
	TopListsOff   = "off"
)

// Defaults of what is not set, and the most websites with numbers of their own.
const (
	DefaultKeepTenSecondsHours = 6
	DefaultKeepMinuteHours     = 48
	DefaultKeepTenMinuteDays   = 14
	defaultRequestsKeepHours   = 720 // D66: retention.raw_ip_days decides
	defaultRequestsMaxSizeMB   = 512
	DefaultMaxTracked          = 32
	MaxMaxTracked              = 4096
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
	config_defaults.SetIfZero(&m.Keep.TenSecondsHours, DefaultKeepTenSecondsHours)
	config_defaults.SetIfZero(&m.Keep.MinuteHours, DefaultKeepMinuteHours)
	config_defaults.SetIfZero(&m.Keep.TenMinuteDays, DefaultKeepTenMinuteDays)
	config_defaults.SetIfZero(&m.Requests.KeepHours, defaultRequestsKeepHours)
	config_defaults.SetIfZero(&m.Requests.MaxSizeMB, defaultRequestsMaxSizeMB)
	config_defaults.SetIfZero(&m.Websites.MaxTracked, DefaultMaxTracked)
	config_defaults.SetIfZero(&m.Websites.TopLists, TopListsFull)
}

// Check refuses settings that no monitoring can run with. Call it after SetDefaults.
func (m *MonitoringConfig) Check() error {
	if err := m.checkLimits(); err != nil {
		return err
	}
	k := m.Keep
	if k.TenSecondsHours > k.MinuteHours || k.MinuteHours > k.TenMinuteDays*24 {
		return invalid("keep", "ten_seconds_hours <= minute_hours <= ten_minute_days*24 required")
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
		{"keep.ten_seconds_hours", m.Keep.TenSecondsHours, 1, 24},
		{"keep.minute_hours", m.Keep.MinuteHours, 6, 168},
		{"keep.ten_minute_days", m.Keep.TenMinuteDays, 1, 90},
		{"requests.keep_hours", m.Requests.KeepHours, 1, 720},
		{"requests.max_size_mb", m.Requests.MaxSizeMB, 16, 4096},
		{"websites.max_tracked", m.Websites.MaxTracked, 1, MaxMaxTracked},
		{"websites.top_lists_active_cap", m.Websites.TopListsActiveCap, 0, MaxMaxTracked},
		{"websites.max_size_mb", m.Websites.MaxSizeMB, 0, 65536},
	} {
		if n.value < n.min || n.value > n.max {
			return invalid(n.key, "%d is not between %d and %d", n.value, n.min, n.max)
		}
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
		{"keep.minute_hours", m.Keep.MinuteHours == next.Keep.MinuteHours},
		{"keep.ten_minute_days", m.Keep.TenMinuteDays == next.Keep.TenMinuteDays},
		{"keep.ten_seconds_hours", m.Keep.TenSecondsHours == next.Keep.TenSecondsHours},
		{"mounts", slices.Equal(m.Mounts, next.Mounts)},
		{"requests.enabled", (m.Requests.Enabled == nil || *m.Requests.Enabled) == (next.Requests.Enabled == nil || *next.Requests.Enabled)},
		{"requests.keep_hours", m.Requests.KeepHours == next.Requests.KeepHours},
		{"requests.max_size_mb", m.Requests.MaxSizeMB == next.Requests.MaxSizeMB},
		{"websites.max_size_mb", m.Websites.MaxSizeMB == next.Websites.MaxSizeMB},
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
