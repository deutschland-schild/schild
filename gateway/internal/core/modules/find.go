package modules

import (
	"fmt"
	"reflect"
	"strings"
)

// ConnectsToOthers is a service that calls other modules directly.
type ConnectsToOthers interface {
	// Connect is called once, after Build of every module and before Start of any. The
	// service looks up the modules it needs with Find and All, and keeps them in fields.
	// That is the only place for a lookup: a request never searches for a module. An
	// error refuses the config.
	Connect(others Others) error
}

// Others are the services of one config, the caller's own included.
type Others []SchildService

// All returns the services that are a T, an interface of a contract.
func All[T any](others Others) []T {
	var found []T
	for _, m := range others {
		if t, ok := m.(T); ok {
			found = append(found, t)
		}
	}
	return found
}

// Find returns the one service that is a T. ok is false when the build has
// none. More than one is an error: a build then has two modules for one job,
// and which of them answers must not be left to their order.
func Find[T any](others Others) (found T, ok bool, err error) {
	all := All[T](others)
	switch len(all) {
	case 0:
		return found, false, nil
	case 1:
		return all[0], true, nil
	}
	names := make([]string, len(all))
	for i, m := range all {
		names[i] = fmt.Sprintf("%T", m)
	}
	return found, false, fmt.Errorf("the build has %d modules that are a %s, and only one may be: %s", len(all), reflect.TypeFor[T](), strings.Join(names, ", "))
}
