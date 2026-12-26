//go:build !release

package behaviourtest

import (
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/impl"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/impl/behaviour_engine"
)

// BehaviourService is the service of the module.
type BehaviourService = impl.BehaviourService

// WarmState is one page of the counts that a node hands to another one.
type WarmState = behaviour_engine.Warm

// WarmClient is what a WarmState says of one client.
type WarmClient = behaviour_engine.WarmClient

// SetEngineHashKey sets the key of the hashes, before an engine of the process counts anything.
func SetEngineHashKey(key [16]byte) {
	behaviour_engine.SetHashKey(key)
}

// BlockReleaseResult is the answer of the integration API to the release of a block.
type BlockReleaseResult = impl.ReleaseResult

// OnBlockRuns is called right after a block of an incident began here.
var OnBlockRuns = &impl.TestBlockRuns

// OnLiftWrite is called before a lift is written to the group. Its error is that of the write.
var OnLiftWrite = &impl.TestLiftWrite

// OnClientBlocks is called before and after a release, an erasure or an unblock acts on the blocks
// of a client.
var OnClientBlocks = &impl.TestClientBlocks
