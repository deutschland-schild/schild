// Package config is what an operator can set for the audit log: the settings of the Caddy module
// schild.audit_log, their defaults and their checks.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/audit"
	"github.com/deutschland-schild/schild/gateway/internal/lib/duration_settings"
)

// The first word of Output.
const (
	outputStdout = "stdout"
	outputFile   = "file"
)

// unlimited is the Keep that deletes no change.
const unlimited = "unlimited"

// AuditLogConfig is the block audit_log of the global option schild.
type AuditLogConfig struct {
	// Keep is how long changes, credentials and privacy entries are kept: a number of days as in
	// Caddy, 365d, or the word unlimited. "" is audit.DefaultKeepDays. Read it with Days.
	Keep string `json:"keep,omitempty"`
	// Output gets a copy of every entry as one line of JSON, as the output of a log of Caddy:
	// stdout, or file and its path. Without it there is no copy.
	Output []string `json:"output,omitempty"`
}

// Days are the days a change is kept, 0 for unlimited. Call it after Check.
func (c *AuditLogConfig) Days() int64 {
	days, err := c.days()
	if err != nil {
		return audit.DefaultKeepDays
	}
	return days
}

func (c *AuditLogConfig) days() (int64, error) {
	switch c.Keep {
	case "":
		return audit.DefaultKeepDays, nil
	case unlimited:
		return 0, nil
	}
	keep, err := caddy.ParseDuration(c.Keep)
	if err != nil {
		return 0, fmt.Errorf("%q is neither a length of time such as 365d nor the word unlimited", c.Keep)
	}
	if err := duration_settings.Check(caddy.Duration(keep), duration_settings.Day, audit.MinKeepDays*duration_settings.Day, audit.MaxKeepDays*duration_settings.Day); err != nil {
		return 0, err
	}
	return int64(keep / duration_settings.Day), nil
}

// Check refuses settings no audit log can run with.
func (c *AuditLogConfig) Check() error {
	if _, err := c.days(); err != nil {
		return contract.Errf(contract.CodeConfig, "audit_log.keep: %v", err)
	}
	if len(c.Output) == 0 || c.OutputIsStdout() {
		return nil
	}
	if path := c.OutputFile(); !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return contract.Errf(contract.CodeConfig, "audit_log.output: %q is neither stdout nor file and an absolute path", strings.Join(c.Output, " "))
	}
	return nil
}

// OutputIsStdout reports whether the copy goes to the standard output.
func (c *AuditLogConfig) OutputIsStdout() bool {
	return len(c.Output) == 1 && c.Output[0] == outputStdout
}

// OutputFile is the path of the file that gets the copy, "" for none.
func (c *AuditLogConfig) OutputFile() string {
	if len(c.Output) == 2 && c.Output[0] == outputFile {
		return c.Output[1]
	}
	return ""
}
