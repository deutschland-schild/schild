package retention

import (
	"encoding/json"
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/jsonx"
)

// RetentionConfig says how long data is kept. In the config file it is the section
// retention, which contract/config reads, checks and fills with its defaults. The
// audit log names the fields as the file does.
type RetentionConfig struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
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

// with is c after a change: the fields that change sets, and the others of c.
func (c RetentionRuntimeConfig) with(change RetentionRuntimeConfig) RetentionRuntimeConfig {
	if change.RawIPDays != nil {
		c.RawIPDays = change.RawIPDays
	}
	if change.EventsDays != nil {
		c.EventsDays = change.EventsDays
	}
	if change.SummariesDays != nil {
		c.SummariesDays = change.SummariesDays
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

// effectiveConfig is what counts: the config file, and on top of it what people
// changed in the dashboard.
func effectiveConfig(file RetentionConfig, runtime RetentionRuntimeConfig) RetentionConfig {
	set := func(v *int, days *int) {
		if days != nil {
			*v = *days
		}
	}
	set(&file.RawIPDays, runtime.RawIPDays)
	set(&file.EventsDays, runtime.EventsDays)
	set(&file.SummariesDays, runtime.SummariesDays)
	return file
}

type runtimeField struct {
	key  string
	days *int
	max  int // as in schild.schema.json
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
