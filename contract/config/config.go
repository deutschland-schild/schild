// Package config loads lab.yaml: YAML 1.2 -> JSON -> contracts/config/lab.schema.json -> strict
// typed decode -> defaults -> checks that live in code, not only in the schema (test profile
// never in release builds). It also holds the types of the settings that travel in the APIs of
// the gateway (behaviour.go) and the profiles both share. The gateway itself reads its settings
// from the Caddyfile.
package config

import "errors"

// Default path and environment variable of the lab (contracts/conventions.md).
const (
	LabPathDefault = "/etc/schild-lab/lab.yaml"
	LabPathEnv     = "SCHILD_LAB_CONFIG"
)

// ErrTestProfileInRelease is returned when a release build sees profile test.
var ErrTestProfileInRelease = errors.New("config: profile test is not available in release builds")

// Defaults of the CRS, also what the agent API and the dashboard show without the module
// that inspects the requests (D101).
const (
	DefaultParanoiaLevel           = 1
	DefaultInboundAnomalyThreshold = 5
)

// ModeObserve and ModeAutoblock say whether a gateway blocks (D89): the test profile only
// observes. There is no setting for it.
const (
	ModeObserve   = "observe"
	ModeAutoblock = "autoblock"
)

func boolp(b bool) *bool      { return &b }
func intp(i int) *int         { return &i }
func f64p(f float64) *float64 { return &f }
func orStr(s *string, d string) {
	if *s == "" {
		*s = d
	}
}
func orInt(i *int, d int) {
	if *i == 0 {
		*i = d
	}
}
