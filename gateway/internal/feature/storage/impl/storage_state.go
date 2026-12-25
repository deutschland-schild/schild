package impl

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/background_loops"
)

// StorageState is the open database and the work on it. It outlives a reload: the modules
// of both configs use the database at the same time, and a clean-up that runs goes on.
type StorageState struct {
	// dependencies
	core modules.SchildCore

	// instantiated
	database  *store.Store
	retention *retention.Retention
	// changedRetention is what people changed of its settings.
	changedRetention *retention.RuntimeConfigStore
	// regularWork has a loop each, by name.
	regularWork map[string]func(context.Context)

	// state
	usesAuditLog sync.Once // it is the same one in every config
	budget       atomic.Pointer[diskbudget.Figures]
	// settingsLogLock is held from the last entry of the log of settings to the next one.
	settingsLogLock sync.Mutex
	// rulesSwitchedOn: the group switched a rule repository on, in a build without schild.waf.
	rulesSwitchedOn atomic.Bool
	// latest is the service that was started last, before the first start the first one built.
	latest atomic.Pointer[StorageService]
	// lifecycleLock guards the count of the configs that are started. The database closes
	// with the last one: a config that follows starts before the one before it stops.
	lifecycleLock  sync.Mutex
	startedConfigs int
	loops          background_loops.BackgroundLoops
	endLoops       context.CancelFunc
}

// lastStopWait is how long the last Stop waits for a clean-up that runs.
const lastStopWait = 5 * time.Second

// OpenStorageState opens schild.db, creates it when there is none, and upgrades one of an
// older release. The first start of a data directory is noted in it.
func OpenStorageState(core modules.SchildCore) (*StorageState, error) {
	database, err := store.OpenMigrate(storage.DatabasePath(core.DataDir), core.Log)
	if err != nil {
		return nil, fmt.Errorf("open store in %s: %w", core.DataDir, err)
	}
	if ctx := context.Background(); database.InstalledAt(ctx).IsZero() {
		if err := database.SetInstalledAt(ctx, time.Now()); err != nil {
			core.Log.Warn("storage: the time of the first start was not noted, the next start tries again", "err", err)
		}
	}
	s := &StorageState{core: core, database: database,
		changedRetention: retention.LoadRuntimeConfig(context.Background(), database, core.Log),
		loops:            background_loops.BackgroundLoops{Log: core.Log}}
	s.retention = retention.NewRetention(database, func() retention.RetentionInForce { return s.latest.Load().Retention() }, core.Log)
	s.regularWork = map[string]func(context.Context){"retention": s.retention.Run, "storage-budget": s.checkDiskBudgetRegularly}
	return s, nil
}

// start is called for each config that starts, stop for each that stops.
func (s *StorageState) start(service *StorageService) (first bool) {
	s.latest.Store(service)
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs++; s.startedConfigs > 1 {
		return false
	}
	var ctx context.Context
	ctx, s.endLoops = context.WithCancel(context.Background())
	for name, work := range s.regularWork {
		s.loops.Start(ctx, name, work)
	}
	return true
}

func (s *StorageState) stop() {
	s.lifecycleLock.Lock()
	defer s.lifecycleLock.Unlock()
	if s.startedConfigs--; s.startedConfigs > 0 {
		return
	}
	s.endLoops()
	if left := s.loops.Wait(lastStopWait); left != nil {
		s.core.Log.Warn("storage: background work does not end, schild.db closes without waiting for it", "loops", left)
	}
	if err := s.database.Close(); err != nil {
		s.core.Log.Warn("schild.db did not close", "err", err)
	}
}

// Destruct closes the database for a gateway that never started. Otherwise it is closed
// already, and closing it again does nothing.
func (s *StorageState) Destruct() error { return s.database.Close() }
