package impl

import (
	"context"
	"log/slog"
	"reflect"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// GeoService is the geo database of one config:
//
//   - NewGeoService opens the files. None at all, or broken ones, is no error
//   - Start keeps them fresh in the background
//   - Stop ends that. Lookup still answers requests on their way
type GeoService struct {
	*GeoDatabase

	// dependencies
	cfg   config.GeoConfig
	state *GeoState
	log   *slog.Logger

	// instantiated
	updater    *databaseUpdater // nil: the provider does not download
	openError  error
	background context.Context
	cancel     context.CancelFunc

	// state
	runningLoops sync.WaitGroup
}

// GeoState is what the services of two configs share during a reload, and what must not
// be lost in it. There is one for each running gateway.
type GeoState struct {
	// downloading has room for one: two updaters never write into a directory at once.
	downloading chan struct{}
	// settings are those of the last updater. Only who is downloading touches them.
	settings config.GeoConfig
	// lastFailure is nil when the last download worked.
	lastFailure atomic.Pointer[failedDownload]

	missingDatabaseLock   sync.Mutex
	missingDatabaseLogged string // what the log last said about a missing database
}

const restartCrashedLoopAfter = time.Minute

func NewGeoService(cfg config.GeoConfig, state *GeoState, log *slog.Logger) *GeoService {
	s := &GeoService{cfg: cfg, state: state, log: log}
	s.GeoDatabase, s.updater, s.openError = openConfiguredDatabase(cfg, log)
	if s.updater != nil {
		// Without an updater the failure is one of a provider used before.
		s.lastFailure = &state.lastFailure
	}
	s.background, s.cancel = context.WithCancel(context.Background())
	return s
}

func NewGeoState() *GeoState { return &GeoState{downloading: make(chan struct{}, 1)} }

func (s *GeoService) GeoStage() hot_path.GeoStage { return for_hot_path.NewGeoStage(s) }

func (*GeoService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*GeoService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *GeoService) Start() {
	s.logMissingDatabase()
	// The download is the only connection geo opens, and no request waits for it.
	if s.updater != nil {
		s.runInBackground("geo-download", s.runUpdater)
	}
	s.runInBackground("geo-reload", s.reloadChangedFiles)
}

func (s *GeoService) Stop() {
	s.cancel()
	s.runningLoops.Wait()
}

// logMissingDatabase says it once, not at every reload.
func (s *GeoService) logMissingDatabase() {
	missing := ""
	if s.openError != nil {
		missing = s.cfg.DBPath + ": " + s.openError.Error()
	}
	if isNew := s.state.rememberMissingDatabase(missing); s.openError == nil || !isNew {
		return
	}
	if _, ok := FindDatabaseFile(s.cfg.DBPath); !ok {
		s.log.Info(missingDatabaseNote(s.cfg))
		return
	}
	s.log.Warn("geo database not loaded: country and network of an address stay unknown, everything else works", "err", s.openError)
}

// runUpdater waits until the updater of the config before has ended.
func (s *GeoService) runUpdater(ctx context.Context) {
	select {
	case s.state.downloading <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-s.state.downloading }()
	if !reflect.DeepEqual(s.state.settings, s.cfg) {
		// A failure with other settings says nothing about these.
		s.state.settings = s.cfg
		s.state.lastFailure.Store(nil)
	}
	// The updater before may have brought a file since this database was opened.
	// An error comes again in reloadChangedFiles, which logs it.
	_ = s.reload()
	s.updater.run(ctx)
}

// reloadChangedFiles sees files that something else than the updater replaced.
func (s *GeoService) reloadChangedFiles(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := s.reload(); err != nil {
			// That there is none is in the log since the start.
			if _, ok := FindDatabaseFile(s.cfg.DBPath); ok {
				s.log.Warn("geo reload", "err", err)
			}
		}
	}
}

// runInBackground runs f until Stop. The files come from outside: a panic in f is logged
// and takes nothing down, and f starts again.
func (s *GeoService) runInBackground(name string, f func(context.Context)) {
	s.runningLoops.Go(func() {
		for s.runAndRecover(name, f) {
			select {
			case <-s.background.Done():
				return
			case <-time.After(restartCrashedLoopAfter):
			}
		}
	})
}

func (s *GeoService) runAndRecover(name string, f func(context.Context)) (panicked bool) {
	defer func() {
		if p := recover(); p != nil {
			panicked = true
			s.log.Error("background loop crashed, starts again in a minute (request handling is not affected)",
				"loop", name, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	f(s.background)
	return false
}

// rememberMissingDatabase reports whether missing differs from what it was given last.
func (g *GeoState) rememberMissingDatabase(missing string) (isNew bool) {
	g.missingDatabaseLock.Lock()
	defer g.missingDatabaseLock.Unlock()
	isNew = g.missingDatabaseLogged != missing
	g.missingDatabaseLogged = missing
	return isNew
}

// Destruct has nothing to close. A StatePool takes only states that have it.
func (*GeoState) Destruct() error { return nil }

var (
	_ modules.SchildService     = (*GeoService)(nil)
	_ geo.Geo                   = (*GeoService)(nil)
	_ geo.HasDatabaseSource     = (*GeoService)(nil)
	_ geo.CalledFromHotPath     = (*GeoService)(nil)
	_ hot_path.ProvidesGeoStage = (*GeoService)(nil)
)
