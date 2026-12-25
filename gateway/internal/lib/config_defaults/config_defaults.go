// Package config_defaults fills the fields that a config leaves out.
package config_defaults

// SetIfZero sets a field that still has its zero value. So a zero that somebody
// wrote into the config counts as left out. A field where 0 or false means
// something of its own needs a pointer.
func SetIfZero[T comparable](field *T, value T) {
	var zero T
	if *field == zero {
		*field = value
	}
}
