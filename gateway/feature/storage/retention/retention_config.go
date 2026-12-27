// Package retention is how long data is kept: what the config sets, what people change in the
// dashboard, and what counts of both. internal/retention_job.go deletes by it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package retention

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/jsonx"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
	"github.com/deutschland-schild/schild/gateway/internal/lib/size_settings"
)

// RetentionConfig is what the config sets of how long data is kept: the block storage of the
// global option schild. A length of time that it sets is fixed. One it leaves out people can
// change in the dashboard.
type RetentionConfig struct {
	KeepRawIPs    *caddy.Duration `json:"keep_raw_ips,omitempty" caddyfile:"dashboard"`
	KeepEvents    *caddy.Duration `json:"keep_events,omitempty" caddyfile:"dashboard"`
	KeepSummaries *caddy.Duration `json:"keep_summaries,omitempty" caddyfile:"dashboard"`
	// MaxSize is how large schild.db gets, in bytes.
	MaxSize int64 `json:"max_size" caddyfile:"size"`
}

// RetentionInForce is how long data is kept now. The audit log and the APIs name the fields so.
type RetentionInForce struct {
	RawIPDays     int `json:"keep_raw_ips_days"`
	EventsDays    int `json:"keep_events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"keep_summaries_days"`
}

// Defaults of what nobody sets, and the most that can be set.
const (
	defaultRawIPDays     = 14 // as long as its event (D51)
	defaultEventsDays    = 14
	defaultMaxSize       = 100 * size_settings.MiB
	defaultSummariesDays = 90

	maxRawIPDays     = 30
	maxEventsDays    = 90
	maxSummariesDays = 730
)

// ErrSetInConfig refuses a change of a value the config sets: it can only be changed there.
var ErrSetInConfig = errors.New("set in the Caddyfile (module storage), and can only be changed there")

// SetDefaults fills in the size. The other fields stay as they are, see RetentionConfig.
func (file *RetentionConfig) SetDefaults() {
	config_defaults.SetIfZero(&file.MaxSize, defaultMaxSize)
}

// Check refuses values out of their range. Call it after SetDefaults.
func (file RetentionConfig) Check() error {
	if err := size_settings.Check(file.MaxSize, 10e6, 100e9); err != nil {
		return contract.Errf(contract.CodeConfig, "storage.max_size: %v", err)
	}
	for _, k := range []struct {
		key  string
		set  *caddy.Duration
		days int
	}{
		{"keep_raw_ips", file.KeepRawIPs, maxRawIPDays},
		{"keep_events", file.KeepEvents, maxEventsDays},
		{"keep_summaries", file.KeepSummaries, maxSummariesDays},
	} {
		if k.set == nil {
			continue
		}
		if err := duration_settings.Check(*k.set, duration_settings.Day, duration_settings.Day, time.Duration(k.days)*duration_settings.Day); err != nil {
			return contract.Errf(contract.CodeConfig, "storage.%s: %v", k.key, err)
		}
	}
	return nil
}

// fixed are the numbers of days the config sets.
func (file RetentionConfig) fixed() RetentionRuntimeConfig {
	return RetentionRuntimeConfig{RawIPDays: inDays(file.KeepRawIPs), EventsDays: inDays(file.KeepEvents), SummariesDays: inDays(file.KeepSummaries)}
}

func inDays(set *caddy.Duration) *int {
	if set == nil {
		return nil
	}
	return new(duration_settings.In(*set, duration_settings.Day))
}

// Fixed are the names of the values nobody can change in the dashboard.
func (file RetentionConfig) Fixed() []string {
	names := []string{}
	for _, f := range file.fixed().fields() {
		if f.days != nil {
			names = append(names, f.key)
		}
	}
	return names
}

// checkRequest refuses a request for another value than one the config sets.
func (file RetentionConfig) checkRequest(change RetentionRuntimeConfig) error {
	asked := change.fields()
	for i, own := range file.fixed().fields() {
		if own.days != nil && asked[i].days != nil && *asked[i].days != *own.days {
			return ErrSetInConfig
		}
	}
	return nil
}

// RetentionRuntimeConfig is what people change in the dashboard while the gateway
// runs: the body of the call, and what schild.db holds. nil: the value of
// RetentionConfig counts. The size of schild.db is not among them, because it has to
// fit the disk of the host (disk budget, ADR-0011).
type RetentionRuntimeConfig struct {
	RawIPDays     *int `json:"keep_raw_ips_days,omitempty"`
	EventsDays    *int `json:"keep_events_days,omitempty"`
	SummariesDays *int `json:"keep_summaries_days,omitempty"`
}

// readRuntimeConfig reads and checks a stored value. It can come from an older version
// or from another gateway of the group.
func readRuntimeConfig(raw []byte) (RetentionRuntimeConfig, error) {
	var none, c RetentionRuntimeConfig
	var values map[string]any
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return none, contract.Errf(contract.CodeSchema, "storage: not a JSON object")
	}
	known := func(key string) bool {
		return slices.ContainsFunc(c.fields(), func(f runtimeField) bool { return f.key == key })
	}
	for key, value := range values {
		// Decode would take RAW_IP_DAYS too, and null for "not set".
		if !known(key) {
			return none, invalid(key, "unknown setting")
		}
		if value == nil {
			return none, invalid(key, "null is not a number of days")
		}
	}
	if err := jsonx.Decode(values, &c); err != nil {
		return none, contract.Errf(contract.CodeSchema, "storage: %v", err)
	}
	if err := c.Check(); err != nil {
		return none, err
	}
	return c, nil
}

// with is c after a change: the fields that change sets, and the others of c. It keeps no
// pointer of change.
func (c RetentionRuntimeConfig) with(change RetentionRuntimeConfig) RetentionRuntimeConfig {
	if change.RawIPDays != nil {
		c.RawIPDays = new(*change.RawIPDays)
	}
	if change.EventsDays != nil {
		c.EventsDays = new(*change.EventsDays)
	}
	if change.SummariesDays != nil {
		c.SummariesDays = new(*change.SummariesDays)
	}
	return c
}

// Check refuses numbers of days that the config file could not have either.
func (c RetentionRuntimeConfig) Check() error {
	for _, f := range c.fields() {
		if f.days != nil && (*f.days < 1 || *f.days > f.max) {
			return invalid(f.key, "%d is not between 1 and %d", *f.days, f.max)
		}
	}
	return nil
}

// with is what counts: the config, then what people changed in the dashboard, then the
// defaults.
func (file RetentionConfig) with(runtime RetentionRuntimeConfig) RetentionInForce {
	days := runtime.with(file.fixed())
	return RetentionInForce{MaxSizeMB: size_settings.InMiB(file.MaxSize), RawIPDays: orDefault(days.RawIPDays, defaultRawIPDays),
		EventsDays: orDefault(days.EventsDays, defaultEventsDays), SummariesDays: orDefault(days.SummariesDays, defaultSummariesDays)}
}

func orDefault(days *int, standard int) int {
	if days == nil {
		return standard
	}
	return *days
}

type runtimeField struct {
	key  string
	days *int
	max  int
}

func (c RetentionRuntimeConfig) fields() []runtimeField {
	return []runtimeField{
		{"keep_raw_ips_days", c.RawIPDays, maxRawIPDays},
		{"keep_events_days", c.EventsDays, maxEventsDays},
		{"keep_summaries_days", c.SummariesDays, maxSummariesDays},
	}
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeSchema, "storage."+key+": "+format, args...).WithPointer("/storage/" + key)
}
