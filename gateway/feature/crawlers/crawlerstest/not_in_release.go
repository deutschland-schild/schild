//go:build !release

package crawlerstest

import (
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/internal"
)

// CrawlersService is the service of the module.
type CrawlersService = internal.CrawlersService

// CrawlerPoliciesStoreKey is the row of schild.db with the policies.
const CrawlerPoliciesStoreKey = internal.StoreKey
