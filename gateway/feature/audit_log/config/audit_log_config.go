// Package config is what an operator can set for the audit log: the settings of the Caddy module
// schild.audit_log, their defaults and their checks.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"encoding/json"
	"math"
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/audit"
)

// StreamStdout is the Stream that copies to the standard output.
const StreamStdout = "stdout"

// unlimited is the KeepDays that deletes no change.
const unlimited = "unlimited"

// AuditLogConfig is the block audit_log of the global option schild.
type AuditLogConfig struct {
	// KeepDays is how long changes, credentials and privacy entries are kept: a number of days,
	// or the word unlimited. nil is audit.DefaultKeepDays. Read it with Days.
	KeepDays any `json:"keep_days,omitempty"`
	// Stream gets a copy of every entry as one line of JSON: "stdout", or the path of a file.
	// "" is no copy.
	Stream string `json:"stream,omitempty"`
}

// Days are the days a change is kept, 0 for unlimited. Call it after Check.
func (c *AuditLogConfig) Days() int64 {
	if c.KeepDays == unlimited {
		return 0
	}
	if days, ok := wholeNumber(c.KeepDays); ok {
		return days
	}
	return audit.DefaultKeepDays
}

// Check refuses settings no audit log can run with.
func (c *AuditLogConfig) Check() error {
	if c.KeepDays != nil && c.KeepDays != unlimited {
		if days, ok := wholeNumber(c.KeepDays); !ok || days < audit.MinKeepDays || days > audit.MaxKeepDays {
			return contract.Errf(contract.CodeConfig, "audit_log.keep_days: %v is neither a number from %d to %d nor the word unlimited", c.KeepDays, audit.MinKeepDays, audit.MaxKeepDays)
		}
	}
	if s := c.Stream; s != "" && s != StreamStdout && (!filepath.IsAbs(s) || strings.ContainsRune(s, 0)) {
		return contract.Errf(contract.CodeConfig, "audit_log.stream: %q is neither stdout nor an absolute path", s)
	}
	return nil
}

func wholeNumber(v any) (int64, bool) {
	switch v := v.(type) {
	case float64: // as encoding/json reads a number
		return int64(v), v == math.Trunc(v)
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	}
	return 0, false
}
