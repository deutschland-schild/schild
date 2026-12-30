// Package behaviourtest is what the tests of others need of the behaviour rules and the blocks
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package behaviourtest

import (
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal/behaviour_engine"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal/stored_blocks"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// EngineForHotPath is the engine with what it needs of others for a request.
type EngineForHotPath = internal.EngineForHotPath

// BehaviourEngine judges the requests by the settings of one config.
type BehaviourEngine = behaviour_engine.Engine

// EngineConfig is what an engine works by.
type EngineConfig = behaviour_engine.Config

// NewEmptyEngine has counted nothing yet.
func NewEmptyEngine(settings EngineConfig) *BehaviourEngine {
	return behaviour_engine.NewEmptyEngine(settings)
}

// EngineSink takes the events and incidents of an engine.
type EngineSink = behaviour_engine.Sink

// EngineIncident is what a block tells of the request that caused it.
type EngineIncident = behaviour_engine.Incident

// NewStoredBlocks reads and writes the kept blocks in schild.db.
func NewStoredBlocks(database *store.Store) *stored_blocks.StoredBlocks {
	return stored_blocks.NewStoredBlocks(database)
}
