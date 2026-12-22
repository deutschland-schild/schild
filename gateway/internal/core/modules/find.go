package modules

import (
	"fmt"
	"reflect"
	"strings"
)

// All returns the modules of the gateway that are a T, an interface of a
// contract. Call it in Start or later: in New the other modules may not exist
// yet.
func All[T any](c Core) []T {
	var found []T
	for _, m := range c.Running() {
		if t, ok := m.(T); ok {
			found = append(found, t)
		}
	}
	return found
}

// Find returns the one module that is a T. ok is false when the build has
// none. More than one is an error: a build then has two modules for one job,
// and which of them answers must not be left to their order.
func Find[T any](c Core) (found T, ok bool, err error) {
	all := All[T](c)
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
