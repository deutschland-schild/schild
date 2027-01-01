package internal

import (
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/internal/request_ring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/reqring"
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

func TestMonitorFinishedSkipsQuietAllowlist(t *testing.T) {
	now := time.Now().UTC()
	ring, err := request_ring.NewRequestRing(request_ring.RequestRingConfig{StoragePath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ring.Close() })
	m, err := NewMonitor(MonitorConfig{StoragePath: t.TempDir(), RequestRing: ring}, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	makeReq := func(path string, own allowlist.OwnAddress) hot_path.FinishedRequest {
		r, _ := http.NewRequest(http.MethodGet, "http://shop.example"+path, nil)
		return hot_path.FinishedRequest{
			Request:   r,
			Outcome:   decide.Passed,
			Forwarded: true,
			Status:    http.StatusOK,
			Facts: hot_path.RequestFacts{
				Website:   "shop.example",
				Client:    netip.MustParseAddr("198.51.100.10"),
				Start:     now,
				Allowlist: own,
			},
		}
	}

	// Quiet bypass_waf (passed or answered by a lock/maintenance page) must not enter
	// traffic counters or the request ring.
	m.Finished(makeReq("/healthz", allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true}))
	locked := makeReq("/locked", allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true})
	locked.Outcome, locked.Forwarded, locked.Answered, locked.Status = decide.Blocked, false, true, http.StatusServiceUnavailable
	m.Finished(locked)
	// Non-quiet bypass_waf is recorded as before.
	m.Finished(makeReq("/visible", allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: false}))
	// Hard-limit refusals on quiet entries stay recorded.
	limited := makeReq("/limited", allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true})
	limited.Outcome, limited.Forwarded, limited.Status, limited.LimitCode = decide.Blocked, false, http.StatusServiceUnavailable, "requests_busy"
	m.Finished(limited)
	m.flushWrites()

	page, err := ring.Query(t.Context(), reqring.QueryParams{From: now.Add(-time.Minute), To: now.Add(time.Minute), Limit: 10, Filter: reqring.AnyFilter()}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("request ring items = %+v, want /visible and /limited", page.Items)
	}
	got := map[string]bool{page.Items[0].Path: true, page.Items[1].Path: true}
	if !got["/visible"] || !got["/limited"] {
		t.Fatalf("request ring paths = %+v, want /visible and /limited", page.Items)
	}
}
