package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// ReleasedClientsService is the released clients of one config. They lie in the
// ReleasedClientsState, which all configs of the gateway share.
type ReleasedClientsService struct {
	*ReleasedClientsState

	// dependencies
	core  modules.SchildCore
	store *store.Store // of Connect

	// state
	loops background_loops.BackgroundLoops
}

const reloadEvery = time.Minute

func NewReleasedClientsService(core modules.SchildCore, state *ReleasedClientsState) *ReleasedClientsService {
	return &ReleasedClientsService{ReleasedClientsState: state, core: core, loops: background_loops.BackgroundLoops{Log: core.Log}}
}

func (s *ReleasedClientsService) Connect(builtModules modules.BuiltModules) error {
	found, err := builtModules.FindRequired[storage.Storage]()
	if err != nil {
		return err
	}
	s.store = found.Database()
	return nil
}

// Load reads the exceptions for the first config. One that cannot be read does not keep the
// gateway from starting: a client stays blocked until the next Reload.
func (s *ReleasedClientsService) Load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	s.loaded = true
	if err := s.Reload(ctx); err != nil {
		s.core.Log.Error("released clients not read, schild tries again", "err", err)
	}
	return nil
}

func (*ReleasedClientsService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*ReleasedClientsService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *ReleasedClientsService) Start() {
	s.loops.Start(context.Background(), "released-clients", func(ctx context.Context) {
		ticker := time.NewTicker(reloadEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.Reload(ctx)
			}
		}
	})
}

func (s *ReleasedClientsService) Stop() { s.loops.Stop() }

func (s *ReleasedClientsService) Reload(ctx context.Context) error {
	exceptions, err := s.store.ActiveExceptions(ctx, time.Now())
	if err != nil {
		return err
	}
	s.ReplaceExceptions(exceptions)
	return nil
}

var (
	_ modules.SchildService                 = (*ReleasedClientsService)(nil)
	_ modules.ConnectsToOthers              = (*ReleasedClientsService)(nil)
	_ modules.LoadsStoredState              = (*ReleasedClientsService)(nil)
	_ released_clients.EditsReleasedClients = (*ReleasedClientsService)(nil)
	_ cluster.HasSharedTables               = (*ReleasedClientsService)(nil)
	_ cluster.ForgetsErasedClients          = (*ReleasedClientsService)(nil)
)
