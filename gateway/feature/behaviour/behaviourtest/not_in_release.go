//go:build !release

package behaviourtest

import (
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/internal/behaviour_engine"
)

// BehaviourService is the service of the module.
type BehaviourService = internal.BehaviourService

// WarmState is one page of the counts that a node hands to another one.
type WarmState = behaviour_engine.Warm

// WarmClient is what a WarmState says of one client.
type WarmClient = behaviour_engine.WarmClient

// SetEngineHashKey sets the key of the hashes, before an engine of the process counts anything.
func SetEngineHashKey(key [16]byte) {
	behaviour_engine.SetHashKey(key)
}

// BlockReleaseResult is the answer of the integration API to the release of a block.
type BlockReleaseResult = internal.ReleaseResult

// OnBlockRuns is called right after a block of an incident began here.
var OnBlockRuns = &internal.TestBlockRuns

// OnLiftWrite is called before a lift is written to the group. Its error is that of the write.
var OnLiftWrite = &internal.TestLiftWrite

// OnClientBlocks is called before and after a release, an erasure or an unblock acts on the blocks
// of a client.
var OnClientBlocks = &internal.TestClientBlocks
