package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// StorageService is the storage of one config. Everything it does lies in StorageState,
// which all configs of a gateway share.
type StorageService struct {
	// Of other modules, from Connect. behaviour and rules are nil in a build without the
	// module.
	monitoring monitoring.Monitoring
	audit      audit_log.AuditLog
	behaviour  behaviour.KeepsSettings
	rules      waf.Rules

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
	if s.audit, err = modules.FindOrAbsent(others, audit_log.NoAuditLog(s.database)); err != nil {
		return err
	}
	s.usesAuditLog.Do(func() { s.retention.UseAuditLog(s.audit) })
	if s.behaviour, err = modules.FindOrAbsent[behaviour.KeepsSettings](others, nil); err != nil {
		return err
	}
	s.rules, err = modules.FindOrAbsent[waf.Rules](others, nil)
	return err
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
	at := time.Now().UTC()
	if s.start(s) {
		at = s.core.Started
	}
	s.recordSettings(context.Background(), at)
}

func (s *StorageService) Stop() {
	if s.started {
		s.started = false
		s.stop()
	}
}

var (
	_ modules.SchildService          = (*StorageService)(nil)
	_ modules.ConnectsToOthers       = (*StorageService)(nil)
	_ modules.ChangesSettings        = (*StorageService)(nil)
	_ storage.Storage                = (*StorageService)(nil)
	_ hot_path.HasRulesSwitch        = (*StorageService)(nil)
	_ cluster.HasSharedValues        = (*StorageService)(nil)
	_ cluster.HasSharedTables        = (*StorageService)(nil)
	_ cluster.SharesForAbsentModules = (*StorageService)(nil)
)
