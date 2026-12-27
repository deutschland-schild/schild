package rules

import "fmt"

// EnforcementMode says how a rule repository enforces its rules. The Caddyfile calls it mode,
// the APIs, the database and the cluster call it state. Nobody can make another one than those
// below: text from outside goes through ParseEnforcementMode, also in JSON. The zero value is
// no mode: nobody chose one.
type EnforcementMode struct{ name string }

// The three modes of a repository.
var (
	EnforcementOff    = EnforcementMode{"off"}    // no rules, nothing fetched
	EnforcementDetect = EnforcementMode{"detect"} // rules match and are logged, never block
	EnforcementBlock  = EnforcementMode{"block"}
)

func ParseEnforcementMode(name string) (EnforcementMode, error) {
	for _, s := range []EnforcementMode{EnforcementOff, EnforcementDetect, EnforcementBlock} {
		if s.name == name {
			return s, nil
		}
	}
	return EnforcementMode{}, fmt.Errorf("%q is no enforcement mode of a rule repository: off, detect or block", name)
}

func (s EnforcementMode) String() string { return s.name }

// IsZero reports whether nobody chose a mode. JSON leaves such a field out with omitzero.
func (s EnforcementMode) IsZero() bool { return s == EnforcementMode{} }

func (s EnforcementMode) MarshalText() ([]byte, error) { return []byte(s.name), nil }

func (s *EnforcementMode) UnmarshalText(text []byte) (err error) {
	*s, err = ParseEnforcementMode(string(text))
	return err
}
