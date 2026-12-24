package modules

import "context"

// RecordsAppliedConfig is a service that notes which config came into force. The core tells it
// after a start and after each reload, also when nothing changed.
type RecordsAppliedConfig interface {
	// RecordAppliedConfig returns when it is noted. An error changes nothing: the config runs.
	RecordAppliedConfig(ctx context.Context, applied AppliedConfig) error
}

// AppliedConfig is one source of the config that runs.
type AppliedConfig struct {
	Source AppliedConfigSource
	// Content is the source as JSON. That of a Caddyfile is what it was adapted to, with the
	// files it imports.
	Content []byte
}

// AppliedConfigSource says where a config was written.
type AppliedConfigSource string

const (
	FromSchildYAML AppliedConfigSource = "schild_yaml"
	FromCaddyfile  AppliedConfigSource = "caddyfile"
)

// NeverRecordsAppliedConfig stands for a build where nobody notes the config.
var NeverRecordsAppliedConfig RecordsAppliedConfig = neverRecordsAppliedConfig{}

type neverRecordsAppliedConfig struct{}

func (neverRecordsAppliedConfig) RecordAppliedConfig(context.Context, AppliedConfig) error {
	return nil
}
