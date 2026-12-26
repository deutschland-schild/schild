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
	// operator wrote them for a Caddy of his own.
	Content []byte
}

// NeverRecordsAppliedConfig stands for a build where nobody notes the config.
var NeverRecordsAppliedConfig RecordsAppliedConfig = neverRecordsAppliedConfig{}

type neverRecordsAppliedConfig struct{}

func (neverRecordsAppliedConfig) RecordAppliedConfig(context.Context, AppliedConfig) error {
	return nil
}

var _ RecordsAppliedConfig = neverRecordsAppliedConfig{}
