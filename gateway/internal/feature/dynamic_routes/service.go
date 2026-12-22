package dynamic_routes

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// Service is the module in one config: the look of every second. The routes
// themselves outlive it.
type Service struct {
	*DynamicRoutesState
	stop func() // ends the look, nil before Start
}

// NewRoutes returns the routes of the gateway c is from. It reads nothing: a
// routes.json that cannot be read refuses the calls and no config, and the notes
// of the group are there only once the group runs.
func NewDynamicRoutesState(c modules.SchildCore) *DynamicRoutesState {
	return &DynamicRoutesState{core: c}
}

// NewService returns the module of a config.
func NewService(r *DynamicRoutesState) *Service { return &Service{DynamicRoutesState: r} }

// Start begins the look of every second.
func (s *Service) Start() { s.stop = s.core.Loop("routes", s.loop) }

// Stop ends the look. It waits for a look, never for a load: the
// load of a call or of the look is what ends this config, so it returns only
// after Stop did.
func (s *Service) Stop() {
	if s.stop != nil {
		s.stop()
	}
}

func (s *Service) loop(ctx context.Context) {
	// The config that starts read routes.json, and the view may have changed
	// since: look what runs.
	s.mu.Lock()
	s.loadKnown = false
	s.mu.Unlock()
	t := time.NewTicker(routesLookEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.look() {
				s.load(ctx)
			}
		}
	}
}

// load loads the routes and waits for it, or until ctx ends: the load then goes
// on without this config (Stop).
func (s *Service) load(ctx context.Context) {
	loaded := make(chan struct{})
	stop := s.core.Loop("routes", func(context.Context) {
		s.applyRoutes()
		close(loaded)
	})
	select {
	case <-loaded:
		stop()
	case <-ctx.Done():
		go stop()
	}
}

var (
	_ modules.SchildService    = (*Service)(nil)
	_ modules.ChangesCaddyfile = (*Service)(nil)
	_ modules.TakesGroupRoutes = (*Service)(nil)
)
