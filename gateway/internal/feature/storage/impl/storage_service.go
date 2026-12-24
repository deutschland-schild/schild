package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// StorageService is the storage of one config. Everything it does lies in StorageState,
// which all configs of a gateway share.
type StorageService struct {
	// Of another module, from Connect.
	monitoring monitoring.Monitoring

	// state
	*StorageState
	started bool
}

func NewStorageService(state *StorageState) *StorageService {
	return &StorageService{StorageState: state}
}

func (s *StorageService) Connect(others modules.Others) (err error) {
	if s.monitoring, err = modules.FindOrAbsent(others, monitoring.NoMonitoring); err != nil {
		return err
	}
	audit, err := modules.FindOrAbsent(others, audit_log.NoAuditLog(s.database))
	if err != nil {
		return err
	}
	s.usesAuditLog.Do(func() { s.retention.UseAuditLog(audit) })
	return nil
}

// Database is storage.Storage.
func (s *StorageService) Database() *store.Store { return s.database }

// SizeCapUnreachable is storage.Storage.
func (s *StorageService) SizeCapUnreachable() bool { return s.retention.SizeCapUnreachable() }

// CleanUp deletes what is too old or too much now, without waiting for its turn.
func (s *StorageService) CleanUp(ctx context.Context) { s.retention.RunOnce(ctx) }

// DiskBudget is the last check of the space on the disk, nil before the first one.
func (s *StorageService) DiskBudget() *diskbudget.Figures { return s.budget.Load() }

func (*StorageService) StartSlot() modules.StartSlot { return modules.StartSlotStorage }

func (*StorageService) StopSlot() modules.StopSlot { return modules.StopSlotStorage }

func (s *StorageService) Start() {
	s.started = true
	s.start(s)
}

func (s *StorageService) Stop() {
	if s.started {
		s.started = false
		s.stop()
	}
}

var (
	_ modules.SchildService    = (*StorageService)(nil)
	_ modules.ConnectsToOthers = (*StorageService)(nil)
	_ storage.Storage          = (*StorageService)(nil)
)
