package hot_path

// LimitsBodies is the factory of the module for a command that has no gateway to ask, with
// the settings of the config.
type LimitsBodies interface {
	// BodyLimit is the largest body of a request in bytes.
	BodyLimit() int64
}
