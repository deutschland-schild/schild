package impl

import (
	"sync"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events/stored_events"
)

// BehaviourState is what a reload must not lose: the blocks that run, what is
// counted against each client and route, the waves, what the group holds, and
// the writes to schild.db that wait, and what people changed in the settings. The
// settings in force are not in it: during a reload two configs work on one state,
// each by its own.
type BehaviourState struct {
	engine   *behaviour_engine.EngineState
	group    groupBlocks
	eventLog events.EventLog // of the first config, from BehaviourService.Load on
	kept     *keptBlocks
	runtime  runtimeSettings
	// restore reads the kept blocks of clients once per start of the gateway.
	restore sync.Once
}

// NewBehaviourState has counted nothing, and has no block until BehaviourService.UseSettings.
func NewBehaviourState(core modules.SchildCore) *BehaviourState {
	s := &BehaviourState{engine: behaviour_engine.NewEngineState(), eventLog: events.NoEventLog, kept: newKeptBlocks(core.Log)}
	s.engine.KnownHost = func(host string) bool { return isWebsite(core.Websites, host) }
	s.engine.Sink = behaviour_engine.Sink{
		Emit: func(id, typ string, t time.Time, data any, idx events.Index) {
			s.eventLog.EmitWithID(id, typ, t, data, idx)
		},
		Incident: func(in behaviour_engine.Incident) {
			s.eventLog.QueueIncident(&stored_events.Incident{Incident: in.Incident, EventID: in.EventID, Time: in.Time, IP: in.IP, Host: in.Host,
				Status: "blocked", Reason: in.Reason, Sources: []decisions.Source{in.Source}})
		},
	}
	s.kept.from(&s.engine.Sink)
	return s
}

// Destruct has nothing to close: the last config wrote what waited when it stopped.
func (*BehaviourState) Destruct() error { return nil }

// isWebsite reports whether host belongs to a configured website, so that
// invented Host headers cannot push real websites out of the tables. A website
// without hosts takes every one.
func isWebsite(running func() *modules.WebsitesOfConfig, host string) bool {
	if running == nil {
		return true
	}
	of := running()
	for _, w := range of.Websites {
		if len(w.Hosts) == 0 {
			return true
		}
	}
	return of.OwnHost(host)
}
