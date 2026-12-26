// Package retention is how long data is kept: what the config sets, what people change in the
// dashboard, and what counts of both. internal/retention_job.go deletes by it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package retention

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/jsonx"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// RetentionConfig is what the config sets of how long data is kept: the block retention of the
// module schild.storage. A number of days that it sets is fixed. One it leaves out people can
// change in the dashboard.
type RetentionConfig struct {
	RawIPDays     *int `json:"raw_ip_days,omitempty" caddyfile:"dashboard"`
	EventsDays    *int `json:"events_days,omitempty" caddyfile:"dashboard"`
	MaxSizeMB     int  `json:"max_size_mb"`
	SummariesDays *int `json:"summaries_days,omitempty" caddyfile:"dashboard"`
}

// RetentionInForce is how long data is kept now. The audit log names the fields as the config
// does.
type RetentionInForce struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
}

// Defaults of what nobody sets.
const (
	defaultRawIPDays     = 14 // as long as its event (D51)
	defaultEventsDays    = 14
	defaultMaxSizeMB     = 100
	defaultSummariesDays = 90
)

// ErrSetInConfig refuses a change of a value the config sets: it can only be changed there.
var ErrSetInConfig = errors.New("set in the Caddyfile (module storage), and can only be changed there")

// SetDefaults fills in the size. The days stay as they are, see RetentionConfig.
func (file *RetentionConfig) SetDefaults() {
	config_defaults.SetIfZero(&file.MaxSizeMB, defaultMaxSizeMB)
}

// Check refuses values out of their range. Call it after SetDefaults.
func (file RetentionConfig) Check() error {
	if file.MaxSizeMB < 10 || file.MaxSizeMB > 100000 {
		return invalid("max_size_mb", "%d is not between 10 and 100000", file.MaxSizeMB)
	}
	return file.fixed().Check()
}

// fixed are the numbers of days the config sets.
func (file RetentionConfig) fixed() RetentionRuntimeConfig {
	return RetentionRuntimeConfig{RawIPDays: file.RawIPDays, EventsDays: file.EventsDays, SummariesDays: file.SummariesDays}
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
	RawIPDays     *int `json:"raw_ip_days,omitempty"`
	EventsDays    *int `json:"events_days,omitempty"`
	SummariesDays *int `json:"summaries_days,omitempty"`
}

// readRuntimeConfig reads and checks a stored value. It can come from an older version
// or from another gateway of the group.
func readRuntimeConfig(raw []byte) (RetentionRuntimeConfig, error) {
	var none, c RetentionRuntimeConfig
	var values map[string]any
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return none, contract.Errf(contract.CodeSchema, "retention: not a JSON object")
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
		return none, contract.Errf(contract.CodeSchema, "retention: %v", err)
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
	return RetentionInForce{MaxSizeMB: file.MaxSizeMB, RawIPDays: orDefault(days.RawIPDays, defaultRawIPDays),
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
		{"raw_ip_days", c.RawIPDays, 30},
		{"events_days", c.EventsDays, 90},
		{"summaries_days", c.SummariesDays, 730},
	}
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeSchema, "retention."+key+": "+format, args...).WithPointer("/retention/" + key)
}
