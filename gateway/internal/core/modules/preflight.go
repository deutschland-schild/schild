package modules

// HasPreflightLines is a SchildServiceFactory (not a SchildService) with lines of its own
// in `schild preflight`. The command asks a fresh value of each module of the build, before
// Build and without a gateway.
type HasPreflightLines interface {
	// PreflightLines says what the module finds on this host with its settings in the
	// config at configPath (config_file.ModuleSettings). A line starts with "ok        ",
	// "note      " or "WARN      ", and names no secret. An error means that the gateway
	// would not start with these settings.
	PreflightLines(configPath string, getenv func(string) string) ([]string, error)
}
