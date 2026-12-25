package recheck

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// records keeps what it is given.
type records []hot_path.FinishedRequest

func (r *records) RecordRequest(request hot_path.FinishedRequest) { *r = append(*r, request) }

var joinStart = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// checkedAfter is a check that began so long after the first one and took a millisecond.
func checkedAfter(wait time.Duration, path string, request hot_path.FinishedRequest) *hot_path.FinishedRequest {
	request.Request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Facts.Start, request.Duration = joinStart.Add(wait), time.Millisecond
	return &request
}

// Two checks of one request are one record: the reason of the check that would have blocked,
// the time of both, the rules of both, and the path of the last one.
func TestChecksBecomeOneRecord(t *testing.T) {
	first := checkedAfter(0, "/shop/a", hot_path.FinishedRequest{Outcome: decide.WouldBlock, Sources: []decisions.Source{decisions.CRS}, WouldBlockReason: decide.ReasonGatewayObserve,
		Forwarded: true, WAFInspected: true, WAFDuration: 2 * time.Millisecond, WAFScore: 60, BytesIn: 9, UpstreamFailure: hot_path.UpstreamTooSlow, BehaviourOverObservedLimit: true,
		WAFFindings: []events.MatchedRule{{ID: 942100, Severity: "critical"}}, WAFRuleKeys: []string{"942100"}, WAFTopRules: [3]string{"942100"}, WAFCountedRules: []int{942100}})
	last := checkedAfter(5*time.Millisecond, "/a", hot_path.FinishedRequest{Outcome: decide.Logged, Status: 200, Forwarded: true, WAFDuration: time.Millisecond, WAFScore: 10, BytesOut: 7,
		WAFFindings: []events.MatchedRule{{ID: 920300, Severity: "notice"}}, WAFRuleKeys: []string{"920300"}, WAFTopRules: [3]string{"920300"}, WAFTopMessage: "last"})
	var got records
	recheck := NewRecheck()
	outer, inner := recheck.Begin(), recheck.Begin()
	recheck.Finish(t.Context(), inner, FinishedCheck{Request: last, RulesHaveResult: true, Recorder: &got})
	if len(got) != 0 {
		t.Fatal("recorded while a check runs")
	}
	recheck.Finish(t.Context(), outer, FinishedCheck{Request: first, RulesHaveResult: true, Recorder: new(records)})
	if len(got) != 1 {
		t.Fatalf("%d records for the last check, want 1", len(got))
	}
	one := got[0]
	if one.Outcome != decide.WouldBlock || one.WouldBlockReason != decide.ReasonGatewayObserve || !slices.Equal(one.Sources, []decisions.Source{decisions.CRS}) || one.Status != 200 {
		t.Errorf("outcome %s by %v because of %s, status %d", one.Outcome, one.Sources, one.WouldBlockReason, one.Status)
	}
	if !one.Rechecked || !slices.Equal(one.CheckedPaths, []string{"/shop/a", "/a"}) || one.Request.URL.Path != "/a" {
		t.Errorf("rechecked %v, paths %v, recorded with %s", one.Rechecked, one.CheckedPaths, one.Request.URL.Path)
	}
	if !one.Facts.Start.Equal(joinStart) || one.Duration != 6*time.Millisecond || one.WAFDuration != 3*time.Millisecond || !one.WAFInspected {
		t.Errorf("from %s for %s, rules %s", one.Facts.Start, one.Duration, one.WAFDuration)
	}
	if one.BytesIn != 9 || one.BytesOut != 7 || one.UpstreamFailure != hot_path.UpstreamTooSlow || !one.BehaviourOverObservedLimit {
		t.Errorf("%d bytes in, %d out, upstream %d, over the limit %v", one.BytesIn, one.BytesOut, one.UpstreamFailure, one.BehaviourOverObservedLimit)
	}
	if !slices.Equal(one.WAFRuleKeys, []string{"942100", "920300"}) || one.WAFTopRules != [3]string{"942100", "920300"} || one.WAFScore != 60 || one.WAFTopMessage != "last" || !slices.Equal(one.WAFCountedRules, []int{942100}) {
		t.Errorf("rules %v, top %v, counted %v, score %d, message %q", one.WAFRuleKeys, one.WAFTopRules, one.WAFCountedRules, one.WAFScore, one.WAFTopMessage)
	}
}

// What the rules found in a check that came to no result does not count.
func TestChecksWithoutResultHaveNoFindings(t *testing.T) {
	broke := checkedAfter(0, "/a", hot_path.FinishedRequest{Outcome: decide.Passed, Forwarded: true, WAFRuleKeys: []string{"942100"}, WAFFindings: []events.MatchedRule{{ID: 942100}}, WAFScore: 50})
	last := checkedAfter(time.Millisecond, "/b", hot_path.FinishedRequest{Outcome: decide.Blocked, LimitCode: "waf_timeout", Status: 503})
	var got records
	recheck := NewRecheck()
	recheck.Finish(t.Context(), recheck.Begin(), FinishedCheck{Request: broke, Recorder: &got})
	if len(got) != 1 || got[0].WAFScore != 50 || got[0].Rechecked {
		t.Fatalf("a single check is recorded as it is: %+v", got)
	}
	joined := join([]FinishedCheck{{Request: broke}, {Request: last}})
	if joined.Outcome != decide.Blocked || joined.LimitCode != "waf_timeout" || joined.WAFRuleKeys != nil || joined.WAFScore != 0 || !joined.Rechecked {
		t.Errorf("%+v", joined)
	}
}
