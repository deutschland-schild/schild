package modules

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

// Find returns the module that is a T. ok is false when the build has none.
func Find[T any](c Core) (found T, ok bool) {
	if all := All[T](c); len(all) > 0 {
		return all[0], true
	}
	return found, false
}
