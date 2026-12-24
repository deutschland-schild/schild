package impl

import (
	"context"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// BehaviourState is what a reload must not lose: the blocks that run, what is
// counted against each client and route, the waves, what the group holds, and
// the writes to schild.db that wait, and what people changed in the settings. The
// settings in force are not in it: during a reload two configs work on one state,
// each by its own.
type BehaviourState struct {
	engine   *behaviour_engine.EngineState
	group    groupBlocks
	kept     *keptBlocks
	websites websiteBlocks
	runtime  runtimeSettings
	// restore reads the kept blocks of clients once per start of the gateway.
	restore sync.Once
}

// websiteBlocks are the blocks for one website.
type websiteBlocks struct {
	mu sync.Mutex // one change at a time
	*behaviour_engine.PersistentWebsiteBlocksState
}

// NewBehaviourState also reads the blocks for one website. Those of clients wait for
// UseSettings.
func NewBehaviourState(ctx context.Context, core modules.SchildCore) *BehaviourState {
	if core.GroupHashKey != nil {
		// Before the engine: its tables spread their entries by these hashes.
		behaviour_engine.SetHashKey(*core.GroupHashKey)
	}
	s := &BehaviourState{engine: behaviour_engine.NewEngineState(), kept: newKeptBlocks(core.Store, core.Log),
		websites: websiteBlocks{PersistentWebsiteBlocksState: behaviour_engine.NewPersistentWebsiteBlocksState()}}
	s.engine.KnownHost = func(host string) bool { return isWebsite(core.Sites, host) }
	s.engine.Sink = behaviour_engine.Sink{
		Emit: func(id, typ string, t time.Time, data any, idx eventlog.Index) {
			core.Events.EmitWithID(id, typ, t, data, idx)
		},
		Incident: func(in behaviour_engine.Incident) {
			core.ForBehaviour.Incident(&store.Incident{Incident: in.Incident, EventID: in.EventID, Time: in.Time, IP: in.IP, Host: in.Host,
				Status: "blocked", Reason: in.Reason, Sources: []string{in.Source}})
		},
	}
	s.kept.from(&s.engine.Sink)
	s.loadWebsiteBlocks(ctx)
	return s
}

// Destruct has nothing to close: the last config wrote what waited when it stopped.
func (*BehaviourState) Destruct() error { return nil }

// isWebsite reports whether host belongs to a configured website, so that
// invented Host headers cannot push real websites out of the tables. A website
// without hosts takes every one.
func isWebsite(reg *sites.Registry, host string) bool {
	if reg == nil {
		return true
	}
	v := reg.View()
	if v == nil {
		return true
	}
	for _, w := range v.Websites() {
		if len(w.Hosts) == 0 {
			return true
		}
	}
	return v.OwnHost(host)
}
