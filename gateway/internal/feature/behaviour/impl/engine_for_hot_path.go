package impl

import (
	"net/netip"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/for_hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/internal/feature/bots"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// EngineForHotPath is the engine with what it needs of others for a request.
type EngineForHotPath struct {
	*behaviour_engine.Engine
	// Released may be nil: then no client is.
	Released modules.ReleasedClients
	// Bots is nil in a build without schild.bots: then no bot is a false one.
	Bots bots.BotMatcher
}

func (e *EngineForHotPath) BehaviourStage() hot_path.BehaviourStage {
	return for_hot_path.NewBehaviourStage(e)
}

func (e *EngineForHotPath) Check(r *behaviour.ClientRequest) (behaviour.Block, bool, behaviour.RateLimitHit) {
	r.Released = e.Released
	return e.Engine.Check(r)
}

func (*EngineForHotPath) FingerprintID(kind, raw string) string {
	return behaviour_engine.FingerprintID(kind, raw)
}

func (*EngineForHotPath) HashUser(name string) uint64 { return behaviour_engine.HashUser(name) }

func (e *EngineForHotPath) IsFalseBot(userAgent string, client netip.Addr) bool {
	if e.Bots == nil || userAgent == "" {
		return false
	}
	id, _ := e.Bots.MatchUA(userAgent)
	return id != 0 && e.Bots.Verify(id, client) == bots.BotMismatch
}

var (
	_ behaviour.CalledFromHotPath     = (*EngineForHotPath)(nil)
	_ hot_path.ProvidesBehaviourStage = (*EngineForHotPath)(nil)
)
