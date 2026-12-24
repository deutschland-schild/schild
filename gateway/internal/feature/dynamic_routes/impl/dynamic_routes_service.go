package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes"
	"github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/for_dashboard_api"
)

// DynamicRoutesService looks every second whether the routes, their files and what Caddy
// runs fit together, as long as one config runs. The routes lie in DynamicRoutesState,
// which outlives a reload.
type DynamicRoutesService struct {
	*DynamicRoutesState

	// state
	stopLooking func() // nil before Start
}

func NewDynamicRoutesService(state *DynamicRoutesState) *DynamicRoutesService {
	return &DynamicRoutesService{DynamicRoutesState: state}
}

// Connect takes the group from the first config. It is the same in every other one, and
// requests already use it then.
func (s *DynamicRoutesService) Connect(others modules.Others) error {
	if s.cluster != nil {
		return nil
	}
	with, err := modules.FindOrAbsent(others, cluster.Alone)
	if group := with.Group(); group != nil {
		s.cluster = group
	}
	return err
}

func (*DynamicRoutesService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*DynamicRoutesService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (s *DynamicRoutesService) Start() { s.stopLooking = s.core.Loop("routes", s.lookEverySecond) }

// Stop ends the look. It waits for a look, never for a load: the
// load of a call or of the look is what ends this config, so it returns only
// after Stop did.
func (s *DynamicRoutesService) Stop() {
	if s.stopLooking != nil {
		s.stopLooking()
	}
}

func (s *DynamicRoutesService) DashboardEndpoints() []dashboard.Endpoint {
	return for_dashboard_api.Endpoints(s)
}

func (s *DynamicRoutesService) lookEverySecond(ctx context.Context) {
	// The config that starts read routes.json, and the view may have changed
	// since: look what runs.
	s.viewLock.Lock()
	s.loadKnown = false
	s.viewLock.Unlock()
	ticker := time.NewTicker(routesLookEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.look() {
				s.load(ctx)
			}
		}
	}
}

// load loads the routes and waits for it, or until ctx ends: the load then goes
// on without this config (Stop).
func (s *DynamicRoutesService) load(ctx context.Context) {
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
	_ modules.SchildService                = (*DynamicRoutesService)(nil)
	_ modules.ConnectsToOthers             = (*DynamicRoutesService)(nil)
	_ modules.LoadsSiteBlocks              = (*DynamicRoutesService)(nil)
	_ dynamic_routes.DynamicRoutes         = (*DynamicRoutesService)(nil)
	_ dashboard.ProvidesDashboardEndpoints = (*DynamicRoutesService)(nil)
	_ cluster.TakesGroupRoutes             = (*DynamicRoutesService)(nil)
)
