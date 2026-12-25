package blocked_addresses

import (
	"context"
	"errors"
	"github.com/deutschland-schild/schild/contract/integration"
	"time"
)

// BlockedAddresses are the blocks for one website, set by its owner through the
// integration API. Every call names the website, and nothing of another one is
// seen or changed.
type BlockedAddresses interface {
	BlockedFor(ctx context.Context, website string) []BlockedAddress
	// Block stores b for d from now on, and returns it with its id and
	// its times. ErrTooManyBlocks: the website has the most it may have.
	Block(ctx context.Context, b BlockedAddress, d time.Duration) (BlockedAddress, error)
	// Unblock removes a block that a portal set, and leaves any other.
	Unblock(ctx context.Context, website, id string) (integration.Removal, error)
}

// ErrTooManyBlocks refuses a further block for a website.
var ErrTooManyBlocks = errors.New("website holds the maximum number of manual blocks")
