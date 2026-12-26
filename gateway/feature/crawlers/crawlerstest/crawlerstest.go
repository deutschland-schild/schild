// Package crawlerstest is what the tests of others need of the crawler policies
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package crawlerstest

import (
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/bots"
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/impl"
)

// CrawlersState holds the policies in force, and outlives a reload.
type CrawlersState = impl.CrawlersState

// NewCrawlersState has no policy yet.
func NewCrawlersState(catalogue bots.Bots, now time.Time) *CrawlersState {
	return impl.NewCrawlersState(catalogue, now)
}

// PersistentCrawlersState is what schild.db holds: the policies by website id.
type PersistentCrawlersState = impl.PersistentCrawlersState

// NewPersistentCrawlersState has no policy.
func NewPersistentCrawlersState() *PersistentCrawlersState {
	return impl.NewPersistentCrawlersState()
}
