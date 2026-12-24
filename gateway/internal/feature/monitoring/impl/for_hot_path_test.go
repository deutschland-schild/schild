package impl

import (
	"fmt"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// Every request counts in exactly one class (FEAT-11).
func TestClassOfRequest(t *testing.T) {
	blocked := func(status int, request hot_path.FinishedRequest) hot_path.FinishedRequest {
		request.Outcome, request.Status = decide.Blocked, status
		return request
	}
	for name, tc := range map[string]struct {
		request hot_path.FinishedRequest
		want    monitoring.Class
	}{
		"forwarded":             {hot_path.FinishedRequest{Outcome: decide.Passed, Forwarded: true, Status: 200}, monitoring.Forwarded},
		"forwarded and alerted": {hot_path.FinishedRequest{Outcome: decide.WouldBlock, Forwarded: true, Status: 200}, monitoring.Forwarded},
		"blocked by a rule":     {blocked(403, hot_path.FinishedRequest{Sources: []string{"crs"}}), monitoring.BlockedWAF},
		"shape block":           {blocked(403, hot_path.FinishedRequest{Answered: true, Sources: []string{"distributed:shape"}}), monitoring.BlockedWAF},
		"behaviour block":       {blocked(403, hot_path.FinishedRequest{Answered: true, Sources: []string{"behaviour:scan"}}), monitoring.BlockedBehaviour},
		"rate limit":            {blocked(429, hot_path.FinishedRequest{Answered: true, Sources: []string{"ratelimit:login"}}), monitoring.RateLimited},
		"browser check":         {blocked(403, hot_path.FinishedRequest{Answered: true, HumanCheckAnswered: true, Sources: []string{"human_check:show"}}), monitoring.Challenged},
		"crawler":               {blocked(403, hot_path.FinishedRequest{Answered: true, CrawlersDecided: true, Sources: []string{"crawler:bot"}}), monitoring.BlockedCrawler},
		"too large":             {blocked(413, hot_path.FinishedRequest{LimitCode: "body_too_large"}), monitoring.RejectedLimit},
		"over its share":        {blocked(429, hot_path.FinishedRequest{LimitCode: "body_client_share"}), monitoring.RejectedLimit},
		"share of an address":   {blocked(503, hot_path.FinishedRequest{LimitCode: "body_client_share"}), monitoring.FailBodyBusy},
		"no slot":               {blocked(503, hot_path.FinishedRequest{LimitCode: "waf_busy"}), monitoring.FailBusy},
		"rules too slow":        {blocked(503, hot_path.FinishedRequest{LimitCode: "waf_timeout"}), monitoring.FailTimeout},
		"no rules yet":          {blocked(503, hot_path.FinishedRequest{LimitCode: "waf_timeout", NotReady: true}), monitoring.FailNotReady},
		"panic":                 {hot_path.FinishedRequest{Panicked: true, Status: 503}, monitoring.FailPanic},
	} {
		if got := classOf(&tc.request); got != tc.want {
			t.Errorf("%s: class %d, want %d", name, got, tc.want)
		}
	}
}

// Every rule id of a detection is counted, not only the first eight (FEAT-11
// measurement finding 3a).
func TestRuleIDsNotCut(t *testing.T) {
	var matched []string
	for i := 0; i < 23; i++ {
		matched = append(matched, fmt.Sprint(941100+i))
	}
	matched = append(matched, "941100", "1000007")
	ids := distinct(matched)
	if len(ids) != 24 {
		t.Fatalf("got %d ids: %v", len(ids), ids)
	}
	if ids[0] != "941100" || ids[22] != fmt.Sprint(941122) || ids[23] != "1000007" {
		t.Fatalf("ids: %v", ids)
	}
	if distinct(nil) != nil {
		t.Fatal("no matches, no ids")
	}
}
