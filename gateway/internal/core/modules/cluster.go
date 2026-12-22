package modules

import "context"

// What the group of gateways (ADR-0010) and the modules that share a value
// with it know of each other.

// HasSharedValues is a module with values the gateways of a group share.
type HasSharedValues interface {
	SharedValues() []SharedValue
}

// SharedValue is a JSON object in schild.db that every gateway of a group
// has. The group sees a change of it by itself; the module does not tell it.
type SharedValue struct {
	// Key is the key of the value in schild.db.
	Key string
	// Depth is how deep the object is cut into entries. Two gateways that
	// change different entries both keep their change. With 2, in
	// {"entries": {"shop.example": {…}}} each website is one entry.
	Depth int
	// Take stores value and makes it effective. old is what schild.db held
	// when the group put value together: Take stores with store.Swap, so that a
	// change made here meanwhile is not lost.
	Take func(ctx context.Context, old, value []byte) error
}
