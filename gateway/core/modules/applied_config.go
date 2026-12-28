package modules

import "context"

// RecordsAppliedConfig is a service that notes which config came into force. The core tells it
// after a start and after each reload, also when nothing changed.
type RecordsAppliedConfig interface {
	// RecordAppliedConfig returns when it is noted. An error changes nothing: the config runs.
	RecordAppliedConfig(ctx context.Context, applied AppliedConfig) error
}

// AppliedConfig is the config that runs.
type AppliedConfig struct {
	// Content is Caddy's JSON: the sites, with the files the Caddyfile imports, and in
	// apps.schild the settings of the gateway and its modules. The sites are missing when the
	// operator wrote them for a Caddy of his own. A Caddyfile can hold tokens and password
	// hashes: keep what you need of it, and show nothing that is not known to be harmless.
	Content []byte
}
