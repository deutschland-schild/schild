//go:build !release

package crawlerstest

import (
	"github.com/deutschland-schild/schild/gateway/feature/crawlers/impl"
)

// CrawlersService is the service of the module.
type CrawlersService = impl.CrawlersService

// CrawlerPoliciesStoreKey is the row of schild.db with the policies.
const CrawlerPoliciesStoreKey = impl.StoreKey
