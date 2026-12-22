package geo

import (
	"context"
	"log/slog"
	"reflect"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// GeoState is what the instances of two configs share during a reload, and what
// must not be lost in it. There is one for each ProviderDir.
type GeoState struct {
	// downloading has room for one: two updaters never write into the
	// directory at once.
	downloading chan struct{}
	// settings are those of the last updater, only for who is downloading.
	settings config.Geo
	// failed is the last download when it failed, else nil.
	failed atomic.Pointer[refreshState]

	mu    sync.Mutex
	noted string // what the log last said about a database that is not there
}

// NewShared returns the state of a directory nobody has downloaded into yet.
func NewGeoState() *GeoState { return &GeoState{downloading: make(chan struct{}, 1)} }

// Service is the geo database of one config, and the loops that keep it fresh.
type Service struct {
	*DB
	cfg     config.Geo
	shared  *GeoState
	updater *Updater // nil: the provider does not download
	openErr error
	log     *slog.Logger

	ctx   context.Context
	stop  context.CancelFunc
	loops sync.WaitGroup
}

// NewService opens the database of g. A database that is missing or broken is
// no error: every address is unknown then.
func NewService(g config.Geo, shared *GeoState, log *slog.Logger) *Service {
	s := &Service{cfg: g, shared: shared, log: log}
	s.DB, s.updater, s.openErr = FromConfig(g, log)
	s.refresh = &shared.failed
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s
}

// Start begins the loops that keep the database fresh.
func (s *Service) Start() {
	s.noteMissing()
	// The download is the only outbound connection of geo; it never blocks
	// request handling.
	if s.updater != nil {
		s.loop("geo-download", s.download)
	}
	s.loop("geo-reload", s.watchFile)
}

// Stop ends the loops. Lookups still work: requests on their way ask for them.
func (s *Service) Stop() {
	s.stop()
	s.loops.Wait()
}

// noteMissing says once that there is no database, not at every reload.
func (s *Service) noteMissing() {
	note := ""
	if s.openErr != nil {
		note = s.cfg.DBPath + ": " + s.openErr.Error()
	}
	s.shared.mu.Lock()
	said := s.shared.noted == note
	s.shared.noted = note
	s.shared.mu.Unlock()
	if s.openErr == nil || said {
		return
	}
	if _, ok := Found(s.cfg.DBPath); !ok {
		// No file at all is the normal state of an installation from the
		// tarball: a note, in the words of `schild preflight`.
		s.log.Info(MissingNote(s.cfg))
		return
	}
	s.log.Warn("geo database not loaded: country and network of an address stay unknown, everything else works", "err", s.openErr)
}

// download runs the updater, once that of the config before has ended.
func (s *Service) download(ctx context.Context) {
	select {
	case s.shared.downloading <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-s.shared.downloading }()
	if !reflect.DeepEqual(s.shared.settings, s.cfg) {
		// A failure with other settings says nothing about these.
		s.shared.settings = s.cfg
		s.shared.failed.Store(nil)
	}
	// The updater before may have brought a file since this database was
	// opened. An error comes again in watchFile, which logs it.
	_ = s.Reload()
	s.updater.Run(ctx)
}

// watchFile opens the database again when its file changed.
func (s *Service) watchFile(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.Reload(); err != nil {
			// No database at all was said once at start.
			if _, ok := Found(s.cfg.DBPath); ok {
				s.log.Warn("geo reload", "err", err)
			}
		}
	}
}

// loopRestart is the pause before a crashed loop starts again.
const loopRestart = time.Minute

// loop runs f in the background until Stop. The files come from outside: a
// panic in f is logged and takes nothing down, and f starts again.
func (s *Service) loop(name string, f func(context.Context)) {
	s.loops.Go(func() {
		for s.crashed(name, f) {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(loopRestart):
			}
		}
	})
}

func (s *Service) crashed(name string, f func(context.Context)) (panicked bool) {
	defer func() {
		if p := recover(); p != nil {
			panicked = true
			s.log.Error("background loop crashed, starts again in a minute (request handling is not affected)",
				"loop", name, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	f(s.ctx)
	return false
}

var (
	_ modules.SchildService = (*Service)(nil)
	_ modules.Geo           = (*Service)(nil)
	_ modules.HasGeoSource  = (*Service)(nil)
)
