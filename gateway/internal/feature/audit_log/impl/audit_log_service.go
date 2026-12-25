package impl

import (
	"context"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/internal/feature/audit_log/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
)

// AuditLogService is the audit log of one config. It has only the settings of its own: everything
// else lies in AuditLogState, which all configs of a gateway share.
type AuditLogService struct {
	*AuditLogState

	// dependencies
	settings config.AuditLogConfig
	dataDir  string

	// state
	started bool
}

func NewAuditLogService(settings config.AuditLogConfig, state *AuditLogState, dataDir string) *AuditLogService {
	return &AuditLogService{AuditLogState: state, settings: settings, dataDir: dataDir}
}

func (s *AuditLogService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	group, err := builtModules.FindOrAbsent(cluster.Alone)
	if err != nil {
		return err
	}
	s.connect(found.Database(), group.Identity())
	return nil
}

func (s *AuditLogService) Load(ctx context.Context) error { return s.load(ctx, s.dataDir) }

func (*AuditLogService) StartSlot() modules.StartSlot { return modules.StartSlotAuditLog }

func (*AuditLogService) StopSlot() modules.StopSlot { return modules.StopSlotAuditLog }

func (s *AuditLogService) Start() {
	s.started = true
	s.start(s.settings)
}

// Stop also comes for a config that never started: it must not count that one.
func (s *AuditLogService) Stop() {
	if s.started {
		s.started = false
		s.stop()
	}
}

var (
	_ modules.SchildService        = (*AuditLogService)(nil)
	_ modules.ConnectsToOthers     = (*AuditLogService)(nil)
	_ modules.LoadsStoredState     = (*AuditLogService)(nil)
	_ modules.RecordsAppliedConfig = (*AuditLogService)(nil)
	_ audit_log.AuditLog           = (*AuditLogService)(nil)
	_ audit_log.SharedEntries      = (*AuditLogService)(nil)
)
