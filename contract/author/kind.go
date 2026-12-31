// Package author says who makes a change: a person in the dashboard, an agent, a portal, a
// command, the config, or schild itself.
package author

import (
	"database/sql/driver"
	"fmt"
	"slices"
)

// Kind is the way a change came in. Its values are those of this package; the zero value is
// nobody.
type Kind struct{ name string }

var (
	Dashboard   = Kind{"dashboard"}   // a person who is signed in there
	Agent       = Kind{"agent"}       // a token of the agent API
	Fleet       = Kind{"fleet"}       // the operator's schild-lab Fleet Zone (fleet:blocks)
	Integration = Kind{"integration"} // a portal key of the integration API
	CLI         = Kind{"cli"}         // a command on the host
	Config      = Kind{"config"}      // the Caddyfile
	System      = Kind{"system"}      // schild itself
	Default     = Kind{"default"}     // nobody chose: what holds without a setting
)

// Kinds are all of them.
var Kinds = []Kind{Dashboard, Agent, Fleet, Integration, CLI, Config, System, Default}

func ParseKind(name string) (Kind, error) {
	if k := (Kind{name}); slices.Contains(Kinds, k) {
		return k, nil
	}
	return Kind{}, fmt.Errorf("%q made no change: dashboard, agent, fleet, integration, cli, config, system or default", name)
}

func (k Kind) String() string { return k.name }

// IsZero reports whether nobody is named. JSON leaves such a field out with omitzero.
func (k Kind) IsZero() bool { return k == Kind{} }

// Or is k, or other when nobody is named.
func (k Kind) Or(other Kind) Kind {
	if k.IsZero() {
		return other
	}
	return k
}

func (k Kind) MarshalText() ([]byte, error) { return []byte(k.name), nil }

// UnmarshalText keeps a name this version does not know: it equals no Kind of the package, and one
// such row does not cost the others.
func (k *Kind) UnmarshalText(text []byte) error {
	k.name = string(text)
	return nil
}

func (k Kind) Value() (driver.Value, error) { return k.name, nil }

func (k *Kind) Scan(value any) error {
	switch v := value.(type) {
	case nil:
		*k = Kind{}
	case string:
		k.name = v
	case []byte:
		k.name = string(v)
	default:
		return fmt.Errorf("the author of a change is text in the database, not %T", value)
	}
	return nil
}
