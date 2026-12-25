package impl

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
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
		want    requestClass
	}{
		"forwarded":             {hot_path.FinishedRequest{Outcome: decide.Passed, Forwarded: true, Status: 200}, classForwarded},
		"forwarded and alerted": {hot_path.FinishedRequest{Outcome: decide.WouldBlock, Forwarded: true, Status: 200}, classForwarded},
		"blocked by a rule":     {blocked(403, hot_path.FinishedRequest{Sources: []decisions.Source{decisions.CRS}}), classBlockedWAF},
		"shape block":           {blocked(403, hot_path.FinishedRequest{Answered: true, Sources: []decisions.Source{decisions.DistributedShape}}), classBlockedWAF},
		"behaviour block":       {blocked(403, hot_path.FinishedRequest{Answered: true, Sources: []decisions.Source{decisions.Behaviour("scan")}}), classBlockedBehaviour},
		"rate limit":            {blocked(429, hot_path.FinishedRequest{Answered: true, Sources: []decisions.Source{decisions.RateLimit("login")}}), classRateLimited},
		"browser check":         {blocked(403, hot_path.FinishedRequest{Answered: true, HumanCheckAnswered: true, Sources: []decisions.Source{decisions.NewSource("human_check", "show")}}), classChallenged},
		"crawler":               {blocked(403, hot_path.FinishedRequest{Answered: true, CrawlersDecided: true, Sources: []decisions.Source{decisions.NewSource("crawler", "bot")}}), classBlockedCrawler},
		"too large":             {blocked(413, hot_path.FinishedRequest{LimitCode: "body_too_large"}), classRejectedLimit},
		"over its share":        {blocked(429, hot_path.FinishedRequest{LimitCode: "body_client_share"}), classRejectedLimit},
		"share of an address":   {blocked(503, hot_path.FinishedRequest{LimitCode: "body_client_share"}), classFailBodyBusy},
		"no slot":               {blocked(503, hot_path.FinishedRequest{LimitCode: "waf_busy"}), classFailBusy},
		"rules too slow":        {blocked(503, hot_path.FinishedRequest{LimitCode: "waf_timeout"}), classFailTimeout},
		"no rules yet":          {blocked(503, hot_path.FinishedRequest{LimitCode: "waf_timeout", NotReady: true}), classFailNotReady},
		"panic":                 {hot_path.FinishedRequest{Panicked: true, Status: 503}, classFailPanic},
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

// The monitoring gets everything from the FinishedRequest. The value says from which fields,
// so a new field needs a place here first.
func TestFinishedRequestHasWhatMonitoringNeeds(t *testing.T) {
	record := reflect.TypeFor[countedRequest]()
	from := map[string]string{
		"R":           "Request",
		"Website":     "Facts.Website",
		"Class":       "LimitCode Status NotReady Panicked Answered Sources CrawlersDecided HumanCheckAnswered Outcome Forwarded",
		"WouldBlock":  "Outcome Forwarded",
		"WouldRL":     "BehaviourOverObservedLimit",
		"Detection":   "Outcome Forwarded CrawlersDecided",
		"WaitingPage": "WaitingPage", "Status": "Status",
		"Upstream": "UpstreamFailure", "BytesIn": "BytesIn", "BytesOut": "BytesOut", "Total": "Duration", "UpstreamDur": "UpstreamDuration",
		"Timed": "Timed", "Rechecked": "Rechecked",
		"Client": "Facts.Client", "Country": "Facts.Geo.Country", "ASN": "Facts.Geo.ASN", "ASOrg": "Facts.Geo.ASOrg", "NetClass": "Facts.Geo.NetClass",
		"Rules": "WAFRuleKeys", "EventID": "Logged Facts.EventID", "Score": "WAFScore", "RingRules": "WAFTopRules", "NRingRules": "WAFTopRules",
		"WBReason": "WouldBlockReason", "Pin": "Logged Incident IncidentJoined Answered Outcome CrawlersDecided",
		"Start": "Facts.Start", "Crawler": "CrawlersDecided",
	}
	for i := range record.NumField() {
		field := record.Field(i).Name
		if from[field] == "" {
			t.Errorf("%s.%s has no place in the FinishedRequest", record, field)
		}
		for _, path := range strings.Fields(from[field]) {
			at := reflect.TypeFor[hot_path.FinishedRequest]()
			for name := range strings.SplitSeq(path, ".") {
				next, ok := at.FieldByName(name)
				if !ok {
					t.Fatalf("%s.%s comes from %s, and %s has no field %s", record, field, path, at, name)
				}
				at = next.Type
			}
		}
	}
}
