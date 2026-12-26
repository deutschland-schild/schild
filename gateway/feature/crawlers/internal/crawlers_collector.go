package internal

import "github.com/prometheus/client_golang/prometheus"

// crawlersCollector exposes schild_crawler_requests_total{bot,outcome} with the outcome
// blocked_crawler or would_block, summed over the websites. The bots come from the
// catalogue, never from a request.
type crawlersCollector struct{ state *CrawlersState }

var crawlerRequestsDesc = prometheus.NewDesc("schild_crawler_requests_total",
	"Requests a crawler policy blocked or would have blocked (observe mode, allowlisted address), by catalogue bot id.",
	[]string{"bot", "outcome"}, nil)

func NewCrawlersCollector(state *CrawlersState) prometheus.Collector { return crawlersCollector{state} }

func (x crawlersCollector) Describe(ch chan<- *prometheus.Desc) { ch <- crawlerRequestsDesc }

func (x crawlersCollector) Collect(ch chan<- prometheus.Metric) {
	botCatalogue := x.state.BotCatalogue()
	if botCatalogue == nil {
		return
	}
	for _, counts := range x.state.totalOutcomes() {
		bot := botCatalogue.Bot(counts.Bot)
		if bot == nil {
			continue
		}
		if counts.Blocked > 0 {
			ch <- prometheus.MustNewConstMetric(crawlerRequestsDesc, prometheus.CounterValue, float64(counts.Blocked), bot.ID, "blocked_crawler")
		}
		if counts.WouldBlock > 0 {
			ch <- prometheus.MustNewConstMetric(crawlerRequestsDesc, prometheus.CounterValue, float64(counts.WouldBlock), bot.ID, "would_block")
		}
	}
}

var _ prometheus.Collector = crawlersCollector{}
