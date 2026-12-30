// Package netclass is the kind of the network an address belongs to.
package netclass

import (
	"database/sql/driver"
	"fmt"
	"slices"
)

// Class is one kind of network. Its values are those of this package; the zero value says that
// nobody looked, Unknown that the geo data does not know it.
type Class struct{ name string }

var (
	Residential = Class{"residential"}
	Mobile      = Class{"mobile"}
	CGNAT       = Class{"cgnat"}
	Hosting     = Class{"hosting"}
	Business    = Class{"business"}
	Education   = Class{"education"}
	Government  = Class{"government"}
	Tor         = Class{"tor"}
	VPN         = Class{"vpn"}
	Proxy       = Class{"proxy"}
	Unknown     = Class{"unknown"}
)

// Classes are all of them, in the order of the API enum. The request log stores the place in this
// list, so the order stays and a new one comes at the end.
var Classes = []Class{Residential, Mobile, CGNAT, Hosting, Business, Education, Government, Tor, VPN, Proxy, Unknown}

func Parse(name string) (Class, error) {
	if c := (Class{name}); c.Known() {
		return c, nil
	}
	return Class{}, fmt.Errorf("%q is no kind of network", name)
}

func (c Class) String() string { return c.name }

// IsZero reports whether nobody looked. JSON leaves such a field out with omitzero.
func (c Class) IsZero() bool { return c == Class{} }

// Known reports whether c is one of Classes.
func (c Class) Known() bool { return slices.Contains(Classes, c) }

// OrUnknown is c, or Unknown for one that is not in the vocabulary.
func (c Class) OrUnknown() Class {
	if c.Known() {
		return c
	}
	return Unknown
}

// SharedByCustomers reports whether a provider puts many customers behind one address.
func (c Class) SharedByCustomers() bool { return c == CGNAT || c == Mobile }

// Shared reports whether many people come from one address: the customers of a provider, or the
// users of Tor (decided on 2026-10-28). What one of them does must not cost the others their access,
// so neither the behaviour detection nor a limit blocks such an address.
func (c Class) Shared() bool { return c.SharedByCustomers() || c == Tor }

func (c Class) MarshalText() ([]byte, error) { return []byte(c.name), nil }

// UnmarshalText keeps a name that is not in the vocabulary: Known is false then, and one such row
// does not cost the others.
func (c *Class) UnmarshalText(text []byte) error {
	c.name = string(text)
	return nil
}

func (c Class) Value() (driver.Value, error) { return c.name, nil }

func (c *Class) Scan(value any) error {
	switch v := value.(type) {
	case nil:
		*c = Class{}
	case string:
		c.name = v
	case []byte:
		c.name = string(v)
	default:
		return fmt.Errorf("the kind of a network is text in the database, not %T", value)
	}
	return nil
}
