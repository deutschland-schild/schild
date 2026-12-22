package behaviour

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// WebsiteBlocks are the blocks for one website, set by its owner through the
// integration API. Every call names the website, and nothing of another one is
// seen or changed.
type WebsiteBlocks interface {
	BlocksOfWebsite(ctx context.Context, website string) []modules.WebsiteBlock
	// AddWebsiteBlock stores b for d from now on, and returns it with its id and
	// its times. ErrTooManyBlocks: the website has the most it may have.
	AddWebsiteBlock(ctx context.Context, b modules.WebsiteBlock, d time.Duration) (modules.WebsiteBlock, error)
	// RemoveWebsiteBlock: own is false for a block that was not set through the
	// integration API. It stays.
	RemoveWebsiteBlock(ctx context.Context, website, id string) (found, own bool, err error)
	// ReleaseIncident lifts the block of a client that a scenario set because of
	// a request to website. released is false for any other block.
	ReleaseIncident(ctx context.Context, website, incident string) (found, released bool, err error)
}

// ErrTooManyBlocks refuses a further block for a website.
var ErrTooManyBlocks = errors.New("website holds the maximum number of manual blocks")
