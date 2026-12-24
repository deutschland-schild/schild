package impl

import (
	"errors"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
)

// EventsService is the event log of one config. Of its own it has the observers of that config;
// everything else lies in EventsState, which all configs of a gateway share.
type EventsService struct {
	*EventsState

	// observers come from the Connect of the others.
	observers []events.EventLogObserver

	// state
	started bool
}

func NewEventsService(state *EventsState) *EventsService { return &EventsService{EventsState: state} }

func (s *EventsService) Connect(builtModules modules.BuiltModules) error {
	stored, storageErr := builtModules.FindRequired[storage.Storage]()
	with, metricsErr := builtModules.FindOrAbsent(metrics.NoMetrics)
	group, groupErr := builtModules.FindOrAbsent(cluster.Alone)
	if err := errors.Join(storageErr, metricsErr, groupErr); err != nil {
		return err
	}
	s.connect(stored.Database(), with.Metrics(), group.Identity())
	return nil
}

func (s *EventsService) ObserveEvents(observer events.EventLogObserver) {
	s.observers = append(s.observers, observer)
}

func (*EventsService) StartSlot() modules.StartSlot { return modules.StartSlotEvents }

func (*EventsService) StopSlot() modules.StopSlot { return modules.StopSlotEvents }

func (s *EventsService) Start() {
	s.started = true
	s.start(s.observers)
}

// Stop also comes for a config that never started: it must not count that one.
func (s *EventsService) Stop() {
	if s.started {
		s.started = false
		s.stop()
	}
}

var (
	_ modules.SchildService     = (*EventsService)(nil)
	_ modules.ConnectsToOthers  = (*EventsService)(nil)
	_ events.EventLog           = (*EventsService)(nil)
	_ events.ObservableEventLog = (*EventsService)(nil)
	_ events.CalledFromHotPath  = (*EventsService)(nil)

	_ hot_path.ProvidesFinishedStage = (*EventsService)(nil)
	_ hot_path.FinishedStage         = (*EventsState)(nil)
)
