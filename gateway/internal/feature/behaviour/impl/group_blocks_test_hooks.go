package impl

import (
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// For the tests of a gateway and of a group, which lie in other packages. The
// Core tells them which gateway of a group it is.
var (
	// TestBlockRuns runs right after a block of a record started here.
	TestBlockRuns atomic.Pointer[func(c modules.SchildCore, incident decisions.Incident)]
	// TestLiftWrite runs before a lift is written to the group; its error is the
	// error of the write.
	TestLiftWrite atomic.Pointer[func(c modules.SchildCore, incident decisions.Incident) error]
	// TestClientBlocks runs in clientBlocks under the lock of the blocks: after
	// the blocks of the client were read and before the release, the erasure or
	// the unblock acts (done false), and after it acted (done true).
	TestClientBlocks atomic.Pointer[func(c modules.SchildCore, done bool)]
)
