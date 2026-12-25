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
	storage_config "github.com/deutschland-schild/schild/gateway/internal/feature/storage/config"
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
	tempSpace  hot_path.UsesTempSpace
	audit      audit_log.AuditLog
	behaviour  behaviour.KeepsSettings
	rules      waf.Rules

	// state
	*StorageState
	config  storage_config.StorageConfig
	started bool
}

func NewStorageService(config storage_config.StorageConfig, state *StorageState) *StorageService {
	s := &StorageService{StorageState: state, config: config}
	state.latest.CompareAndSwap(nil, s) // a clean-up before the first start has settings too
	return s
}

func (s *StorageService) Connect(builtModules modules.BuiltModules) (err error) {
	if s.monitoring, err = builtModules.FindOrAbsent(monitoring.NoMonitoring); err != nil {
		return err
	}
	if s.tempSpace, err = builtModules.FindOrAbsent(hot_path.NoTempSpace); err != nil {
		return err
	}
	if s.audit, err = builtModules.FindOrAbsent(audit_log.NoAuditLog(s.database)); err != nil {
		return err
	}
	s.usesAuditLog.Do(func() { s.retention.UseAuditLog(s.audit) })
	if s.behaviour, err = builtModules.FindOrAbsent[behaviour.KeepsSettings](nil); err != nil {
		return err
	}
	s.rules, err = builtModules.FindOrAbsent[waf.Rules](nil)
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
	_ storage.Storage                = (*StorageService)(nil)
	_ hot_path.RulesSwitch           = (*StorageService)(nil)
	_ cluster.ProvidesSharedValues   = (*StorageService)(nil)
	_ cluster.ProvidesSharedTables   = (*StorageService)(nil)
	_ cluster.SharesForAbsentModules = (*StorageService)(nil)
)
