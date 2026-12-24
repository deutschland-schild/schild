package cluster

import (
	"context"
)

// HasSharedValues is a module with values the gateways of a group share.
type HasSharedValues interface {
	SharedValues() []SharedValue
}

// SharedValue is a value that every gateway of a group has, cut into entries. Two
// gateways that change different entries both keep their change. The group sees a
// change of it by itself; the owner does not tell it.
//
// It is a JSON object, unless ListID, NameItem or Whole says otherwise.
type SharedValue struct {
	// Key is the key of the value in schild.db.
	Key string
	// Depth is how deep the object is cut into entries. With 2, in
	// {"entries": {"shop.example": {…}}} each website is one entry.
	Depth int
	// ListID, when set, says that the value is a list of objects: each is one
	// entry, named by this field.
	ListID string
	// NameItem, when set, says the same of a list whose objects have no such
	// field. An error: the item is none of this list, and a stored list with one
	// is not shared. valid false: the item is not taken from another gateway.
	NameItem func(item []byte) (name string, valid bool, err error)
	// Whole: the value is one entry, such as a key.
	Whole bool
	// Read, when set, returns the value in place of schild.db under Key. Take then
	// stores it where Read finds it.
	Read func(ctx context.Context) ([]byte, error)
	// Take stores value and makes it effective. old is what the group read when it
	// put value together: Take stores with store.Swap, so that a change made here
	// meanwhile is not lost. nil: storing it is all there is to do.
	Take func(ctx context.Context, old, value []byte) error
	// OnceForGroup: every gateway makes this value at its first start, and a
	// group needs a single one, such as the keys behind a cookie. One gateway
	// hands its own over, the others wait for it and take it. What lies below
	// "entries", the settings by website, does not wait. Only one value of a
	// build can be of this kind.
	OnceForGroup bool
}

// HasFollowedKeys is a module that holds values of schild.db in memory which the
// group shares without a SharedValue: cut by their shape, field by field.
type HasFollowedKeys interface {
	FollowedKeys() []FollowedKey
}

// FollowedKey is such a value.
type FollowedKey struct {
	// Key is the key of the value in schild.db.
	Key string
	// Follow is told the value once a change of another gateway is stored,
	// empty when it was removed. The fields of an object can arrive one by one.
	Follow func(ctx context.Context, value []byte)
}

// FollowsSharedKey is a module that holds a value of schild.db in memory which the
// group shares without a SharedValue: cut by its shape, field by field.
type FollowsSharedKey interface {
	// SharedKey is the key of the value in schild.db.
	SharedKey() string
	// FollowShared is told the value once a change of another gateway is stored,
	// empty when it was removed. The fields of an object can arrive one by one.
	FollowShared(ctx context.Context, value []byte)
}
