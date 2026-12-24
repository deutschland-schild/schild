package impl

import (
	"context"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// The core calls ChangeSettings and the updates one at a time, as RuntimeConfigStore needs it.

// ChangeSettings is modules.ChangesSettings.
func (s *StorageState) ChangeSettings(settings *contractconfig.Site) {
	settings.Retention = contractconfig.Retention(s.changedRetention.EffectiveConfig(retention.RetentionConfig(settings.Retention)))
}

func (s *StorageService) ChangeRetention(ctx context.Context, change retention.RetentionRuntimeConfig) error {
	if err := s.core.UpdateSettings(ctx, func(file *contractconfig.Site) error {
		return s.changedRetention.Change(ctx, s.audit, retention.RetentionConfig(file.Retention), change)
	}); err != nil {
		return err
	}
	s.core.Log.Info("settings changed in the dashboard")
	s.RecordSettings(ctx)
	return nil
}

func (s *StorageService) RetentionNotApplied() bool { return s.changedRetention.NotApplied() }

// takeRetentionOfGroup takes over what another gateway of the group changed.
func (s *StorageService) takeRetentionOfGroup(ctx context.Context, old, value []byte) error {
	if err := s.core.UpdateSettings(ctx, func(*contractconfig.Site) error {
		return s.changedRetention.TakeFromGroup(ctx, old, value)
	}); err != nil {
		return err
	}
	s.RecordSettings(ctx)
	return nil
}
