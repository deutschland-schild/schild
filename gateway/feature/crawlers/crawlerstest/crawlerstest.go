// Package crawlerstest is what the tests of others need of the crawler policies
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package crawlerstest

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/bots"
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/internal"
)

// CrawlersState holds the policies in force, and outlives a reload.
type CrawlersState = internal.CrawlersState

// NewCrawlersState has no policy yet.
func NewCrawlersState(catalogue bots.Bots, now time.Time) *CrawlersState {
	return internal.NewCrawlersState(catalogue, now)
}

// PersistentCrawlersState is what schild.db holds: the policies by website id.
type PersistentCrawlersState = internal.PersistentCrawlersState

// NewPersistentCrawlersState has no policy.
func NewPersistentCrawlersState() *PersistentCrawlersState {
	return internal.NewPersistentCrawlersState()
}

// StoredPolicy is the policy of one website, and who set it last.
type StoredPolicy = internal.StoredPolicy
