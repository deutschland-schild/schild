package test_config

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// testStorage stands in for the module schild.storage.
type testStorage struct {
	database *store.Store
	keep     retention.RetentionInForce
}

// Storage is the module schild.storage for others, with a database the test has opened.
func Storage(database *store.Store) modules.SchildService {
	return StorageThatKeeps(database, retention.RetentionInForce{RawIPDays: 14, EventsDays: 14, MaxSizeMB: 100, SummariesDays: 90})
}

// StorageThatKeeps is Storage with another retention.
func StorageThatKeeps(database *store.Store, keep retention.RetentionInForce) modules.SchildService {
	return testStorage{database, keep}
}

func (s testStorage) Database() *store.Store { return s.database }

func (testStorage) SizeCapUnreachable() bool { return false }

func (s testStorage) Retention() retention.RetentionInForce { return s.keep }

func (testStorage) FixedRetention() []string { return nil }

func (testStorage) ChangeRetention(context.Context, retention.RetentionRuntimeConfig) error {
	return nil
}

func (testStorage) RetentionNotApplied() bool { return false }

func (testStorage) RecordSettings(context.Context) {}

// RulesOff: as with schild.storage, the group switched no rules on.
func (testStorage) RulesOff() bool { return true }

func (testStorage) StartSlot() modules.StartSlot { return modules.StartSlotStorage }

func (testStorage) StopSlot() modules.StopSlot { return modules.StopSlotStorage }

func (testStorage) Start() {}

func (testStorage) Stop() {}

var (
	_ modules.SchildService = testStorage{}
	_ storage.Storage       = testStorage{}
	_ hot_path.RulesSwitch  = testStorage{}
)
