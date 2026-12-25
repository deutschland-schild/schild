package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// The dashboard marks in its charts when the settings changed. The storage keeps the log of
// that, because the settings of several modules count for it.

// RecordSettings is storage.Storage. The module that calls may be one of a config that is
// over: the settings are those of the config that started last.
func (s *StorageState) RecordSettings(ctx context.Context) {
	if running := s.latest.Load(); running != nil {
		running.recordSettings(ctx, time.Now().UTC())
	}
}

func (s *StorageService) recordSettings(ctx context.Context, at time.Time) {
	s.settingsLogLock.Lock()
	defer s.settingsLogLock.Unlock()
	mode, sum := s.core.Config().Mode, s.sumOfSettings()
	last, err := s.database.LastConfigChange(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return
	}
	change := store.ConfigChange{Time: at, ModeTo: mode, SHA256: sum}
	if last != nil {
		if last.SHA256 == sum {
			return
		}
		change.ModeFrom = last.ModeTo
	}
	if err := s.database.AddConfigChange(ctx, change); err != nil {
		s.core.Log.Warn("configuration change log", "err", err)
	}
}

// sumOfSettings is another one when a setting in force is another one.
func (s *StorageService) sumOfSettings() string {
	settings := struct {
		*contractconfig.Site
		Behaviour *behaviour.SettingsInForce `json:"behaviour"` // null without the module
		Retention retention.RetentionInForce `json:"retention"`
	}{Site: s.core.Config(), Retention: s.Retention()}
	if s.behaviour != nil {
		in := s.behaviour.Settings()
		settings.Behaviour = &in
	}
	raw, _ := json.Marshal(settings)
	if s.rules != nil {
		raw = append(raw, s.rules.SettingsText()...)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
