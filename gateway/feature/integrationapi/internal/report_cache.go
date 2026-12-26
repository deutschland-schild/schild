package internal

import (
	"net/url"
	"strings"
	"sync"
	"time"

	contract "github.com/deutschland-schild/schild/contract/integration"
)

// reportCache answers a report asked again within contract.ReportCache from
// memory, per website and query. The key holds the website of the session.
type reportCache struct {
	mu      sync.Mutex
	reports map[string]cachedReport
}

type cachedReport struct {
	at   time.Time
	body []byte
}

func (c *reportCache) get(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.reports[key]
	if !ok || now.Sub(e.at) >= contract.ReportCache || now.Before(e.at) {
		return nil, false
	}
	return e.body, true
}

func (c *reportCache) put(key string, body []byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reports == nil {
		c.reports = map[string]cachedReport{}
	}
	if len(c.reports) >= 2048 {
		for k, e := range c.reports {
			if now.Sub(e.at) >= contract.ReportCache {
				delete(c.reports, k)
			}
		}
		if len(c.reports) >= 2048 {
			c.reports = map[string]cachedReport{}
		}
	}
	c.reports[key] = cachedReport{at: now, body: body}
}

// reportKey is the cache key of a report: the website of the session, the
// range and filters as asked, and whether the period before is compared. A
// range up to now moves with every call: its key is the range as asked, so
// the report is answered from memory for its cache time.
func reportKey(q url.Values, website, compare string, filters []string) string {
	q.Del("compare")
	q.Del("filter")
	return strings.Join([]string{website, q.Encode(), compare, strings.Join(filters, "\x00")}, "\x01")
}
