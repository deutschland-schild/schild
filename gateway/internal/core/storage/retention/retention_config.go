package retention

import (
	"slices"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/jsonx"
)

// RetentionConfig says how long data is kept. In the config file it is the section
// retention, which contract/config reads, checks and fills with its defaults.
type RetentionConfig struct {
	RawIPDays     int
	EventsDays    int
	MaxSizeMB     int
	SummariesDays int
}

// RetentionRuntimeConfig is what people change in the dashboard while the gateway
// runs: the body of the call, and the part retention of the stored settings. nil: the
// value of RetentionConfig counts. The size of schild.db is not among them, because it
// has to fit the disk of the host (disk budget, ADR-0011).
type RetentionRuntimeConfig struct {
	RawIPDays     *int `json:"raw_ip_days,omitempty"`
	EventsDays    *int `json:"events_days,omitempty"`
	SummariesDays *int `json:"summaries_days,omitempty"`
}

// storedKey is the part of the stored settings that belongs to this package.
const storedKey = "retention"

// TakeRuntimeConfig takes the part of the retention out of the stored settings and
// checks it. They can come from an older version or from another gateway of the group.
func TakeRuntimeConfig(stored map[string]any) (RetentionRuntimeConfig, error) {
	var c RetentionRuntimeConfig
	part, ok := stored[storedKey]
	if !ok {
		return c, nil
	}
	delete(stored, storedKey)
	values, ok := part.(map[string]any)
	if !ok {
		return c, contract.Errf(contract.CodeSchema, "retention: not an object").WithPointer("/retention")
	}
	known := func(key string) bool {
		return slices.ContainsFunc(c.fields(), func(f runtimeField) bool { return f.key == key })
	}
	for key, value := range values {
		// Decode would take RAW_IP_DAYS too, and null for "not set".
		if !known(key) {
			return c, invalid(key, "unknown setting")
		}
		if value == nil {
			return c, invalid(key, "null is not a number of days")
		}
	}
	if err := jsonx.Decode(values, &c); err != nil {
		return RetentionRuntimeConfig{}, contract.Errf(contract.CodeSchema, "retention: %v", err).WithPointer("/retention")
	}
	return c, c.Check()
}

// PutInto writes the fields that are set into the stored settings. The others stay as
// they are there.
func (c RetentionRuntimeConfig) PutInto(stored map[string]any) {
	part, ok := stored[storedKey].(map[string]any)
	if !ok {
		part = map[string]any{}
		stored[storedKey] = part
	}
	for _, f := range c.fields() {
		if f.days != nil {
			part[f.key] = *f.days
		}
	}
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

// EffectiveConfig is what counts: the config file, and on top of it what people
// changed in the dashboard.
func EffectiveConfig(file RetentionConfig, runtime RetentionRuntimeConfig) RetentionConfig {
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
