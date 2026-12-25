package modules

import (
	"fmt"
	"reflect"
	"strings"
)

// ConnectsToOthers is a service that calls other modules directly.
type ConnectsToOthers interface {
	// Connect is called once, after Build of every module and before Load of any. The
	// service looks up the modules it needs with FindRequired, FindOrAbsent and FindAll, and
	// keeps them in fields. That is the only place for a lookup: a request never searches
	// for a module. An error refuses the config.
	//
	// Connect only wires. Another module may not be connected yet and has not loaded what
	// it has stored, so the service asks it for nothing but parts that its Build has made.
	// That way the order of the modules never counts here.
	Connect(builtModules BuiltModules) error
}

// BuiltModules are the services of one config after Build of every module, the caller's own
// included. When Connect gets them, none counts as connected, and none has loaded what it has
// stored.
type BuiltModules []SchildService

// FindAll returns the services that are a T, an interface of a contract.
func (builtModules BuiltModules) FindAll[T any]() []T {
	var found []T
	for _, m := range builtModules {
		if t, ok := m.(T); ok {
			found = append(found, t)
		}
	}
	return found
}

// FindRequired returns the one service that is a T, for a caller that cannot work without
// it. A build that has none is refused, and the error names T.
func (builtModules BuiltModules) FindRequired[T any]() (T, error) {
	found, ok, err := builtModules.findOne[T]()
	if err == nil && !ok {
		err = fmt.Errorf("this build has no module that is a %s, and it is required: build schild with one", reflect.TypeFor[T]())
	}
	return found, err
}

// FindOrAbsent returns the one service that is a T, for a caller that goes on without it.
// In a build that has none, and with an error, it returns absent: the value for "not
// there" of the package that defines T, such as cluster.Alone. It does nothing, so the
// caller calls it like any other.
func (builtModules BuiltModules) FindOrAbsent[T any](absent T) (T, error) {
	found, ok, err := builtModules.findOne[T]()
	if !ok {
		return absent, err
	}
	return found, nil
}

// findOne: ok is false when the build has no T. More than one is an error: a build then
// has two modules for one job, and which of them answers must not be left to their order.
func (builtModules BuiltModules) findOne[T any]() (found T, ok bool, err error) {
	all := builtModules.FindAll[T]()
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
	return found, false, fmt.Errorf("this build has %d modules that are a %s, and only one may be: %s", len(all), reflect.TypeFor[T](), strings.Join(names, ", "))
}
