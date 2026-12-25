package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// Retention is storage.Storage.
func (s *StorageService) Retention() retention.RetentionInForce {
	return s.changedRetention.EffectiveConfig(s.config.Retention)
}

// FixedRetention is storage.Storage.
func (s *StorageService) FixedRetention() []string { return s.config.Retention.Fixed() }

// ChangeRetention is storage.Storage.
func (s *StorageService) ChangeRetention(ctx context.Context, change retention.RetentionRuntimeConfig) error {
	if err := s.changedRetention.Change(ctx, s.audit, s.config.Retention, change); err != nil {
		return err
	}
	s.core.Log.Info("settings changed in the dashboard")
	s.RecordSettings(ctx)
	return nil
}

// RetentionNotApplied is storage.Storage.
func (s *StorageService) RetentionNotApplied() bool { return s.changedRetention.NotApplied() }

// takeRetentionOfGroup takes over what another gateway of the group changed.
func (s *StorageService) takeRetentionOfGroup(ctx context.Context, old, value []byte) error {
	if err := s.changedRetention.TakeFromGroup(ctx, old, value); err != nil {
		return err
	}
	s.RecordSettings(ctx)
	return nil
}
