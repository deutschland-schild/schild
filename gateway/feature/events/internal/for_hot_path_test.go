package internal

import (
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/gateway/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/feature/geo"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
	"github.com/deutschland-schild/schild/gateway/internal/lib/decide"
)

// blockedRequest is one that a rule has blocked.
func blockedRequest() hot_path.FinishedRequest {
	r := httptest.NewRequest("GET", "/wp-login.php?id=1&password=geheim", nil)
	r.Host = "shop.example"
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	return hot_path.FinishedRequest{
		Facts: hot_path.RequestFacts{Start: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), EventID: "3f1c0c5e-1111-4000-8000-000000000001", RequestID: "abcdef0123456789",
			Website: "shop.example", Mode: decide.ModeAutoblock, Client: netip.MustParseAddr("198.51.100.7"), ClientPort: 4444, ClientAttribution: clientip.TCPPeer,
			Geo: geo.GeoInfo{Country: "DE", ASN: 64500, ASOrg: "Example", NetClass: netclass.Residential}},
		Request: r, Outcome: decide.Blocked, Sources: []decisions.Source{decisions.CRS}, Incident: decisions.IncidentOfRecord("K7QM-4XWD"), Logged: true, Status: 403, Duration: 12345678 * time.Nanosecond,
		WAFInspected: true, WAFDuration: 2 * time.Millisecond, WAFScore: 60, WAFTopMessage: "SQL Injection", WAFRuleKeys: []string{"942100"}, WAFBlockingRules: []string{"942100"},
		WAFFindings: []events.MatchedRule{{ID: 942100, Repository: "crs", Msg: "SQL Injection", Severity: "critical"}},
	}
}

// What a listener gets at the end is one event and one incident with the same number, and the
// event is as the contract has it.
func TestFinishedRequestBecomesEventAndIncident(t *testing.T) {
	log := NewLog(nil, "test-node", nil, slog.New(slog.DiscardHandler))
	log.Validate = true
	log.Finished(blockedRequest())
	if len(log.ch) != 1 || len(log.incidents.queue) != 1 {
		t.Fatalf("%d events and %d incidents, want 1 and 1", len(log.ch), len(log.incidents.queue))
	}
	row, incident := <-log.ch, <-log.incidents.queue
	if row.Type != events.RequestBlocked || row.ID != "3f1c0c5e-1111-4000-8000-000000000001" || row.Incident != decisions.IncidentOfRecord("K7QM-4XWD") || row.Path != "/wp-login.php" || row.Sampled {
		t.Errorf("row %+v", row)
	}
	var event struct{ Data events.Request }
	if err := json.Unmarshal(row.Body, &event); err != nil {
		t.Fatal(err)
	}
	if d := event.Data; d.DurationMS != 12.346 || d.WAFMS != 2 || d.Client.Port != 4444 || d.Score != 60 || len(d.Rules) != 1 || strings.Contains(d.Query, "geheim") || d.SessionID == "" {
		t.Errorf("event %+v", d)
	}
	if incident.Incident != decisions.IncidentOfRecord("K7QM-4XWD") || incident.EventID != row.ID || incident.Reason != "942100 SQL Injection" || incident.Host != "shop.example" || incident.IP != "198.51.100.7" {
		t.Errorf("incident %+v", incident)
	}
}

// Answered non-WAF stages (such as access lock / maintenance pages) record their primary decision
// source in the event summary so the dashboard explains why the request was stopped.
func TestAnsweredRequestRecordsSourceInSummary(t *testing.T) {
	log := NewLog(nil, "test-node", nil, slog.New(slog.DiscardHandler))
	req := blockedRequest()
	req.Answered, req.Status, req.Incident, req.WAFFindings, req.WAFRuleKeys = true, 503, decisions.Incident{}, nil, nil
	req.Sources = []decisions.Source{decisions.NewSource("access", "maintenance")}
	log.Finished(req)
	if len(log.ch) != 1 || len(log.incidents.queue) != 0 {
		t.Fatalf("%d events and %d incidents, want 1 and 0", len(log.ch), len(log.incidents.queue))
	}
	row := <-log.ch
	if row.Summary != "access:maintenance" {
		t.Fatalf("summary = %q, want access:maintenance", row.Summary)
	}
}

// The hot path decides whether there is an event, and who has the incident.
func TestFinishedRequestWithoutEventOrIncident(t *testing.T) {
	for name, tc := range map[string]struct {
		change            func(*hot_path.FinishedRequest)
		events, incidents int
	}{
		"not logged":          {func(r *hot_path.FinishedRequest) { r.Logged = false }, 0, 1},
		"joined an incident":  {func(r *hot_path.FinishedRequest) { r.IncidentJoined = true }, 1, 0},
		"a stage answered it": {func(r *hot_path.FinishedRequest) { r.Answered = true }, 1, 0},
		"a panic": {func(r *hot_path.FinishedRequest) {
			*r = hot_path.FinishedRequest{Panicked: true, Request: r.Request, Status: 503}
		}, 0, 0},
		"quiet passed": {func(r *hot_path.FinishedRequest) {
			r.Outcome, r.Status, r.Incident, r.LimitCode, r.Answered = decide.Passed, 200, decisions.Incident{}, "", false
			r.Facts.Allowlist = allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true}
		}, 0, 0},
		"quiet lock page": {func(r *hot_path.FinishedRequest) {
			r.Outcome, r.Status, r.Incident, r.LimitCode, r.Answered = decide.Blocked, 503, decisions.Incident{}, "", true
			r.Facts.Allowlist = allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true}
		}, 0, 0},
		"non-quiet bypass_waf": {func(r *hot_path.FinishedRequest) {
			r.Outcome, r.Status, r.Incident, r.LimitCode, r.Answered = decide.Passed, 200, decisions.Incident{}, "", false
			r.Facts.Allowlist = allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: false}
		}, 1, 0},
		"quiet hard limit with incident": {func(r *hot_path.FinishedRequest) {
			r.LimitCode = "body_too_large"
			r.Facts.Allowlist = allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true}
		}, 1, 1},
		"quiet hard limit overload": {func(r *hot_path.FinishedRequest) {
			r.LimitCode, r.Incident = "requests_busy", decisions.Incident{}
			r.Facts.Allowlist = allowlist.OwnAddress{Level: allow.BypassWAF, Quiet: true}
		}, 1, 0},
	} {
		log, request := NewLog(nil, "test-node", nil, slog.New(slog.DiscardHandler)), blockedRequest()
		tc.change(&request)
		log.Finished(request)
		if len(log.ch) != tc.events || len(log.incidents.queue) != tc.incidents {
			t.Errorf("%s: %d events and %d incidents, want %d and %d", name, len(log.ch), len(log.incidents.queue), tc.events, tc.incidents)
		}
	}
}

// The events get everything from the FinishedRequest. The value says from which fields, so a
// new field needs a place here first.
func TestFinishedRequestHasWhatEventsNeed(t *testing.T) {
	record := reflect.TypeFor[events.Request]()
	from := map[string]string{
		"RequestID": "Facts.RequestID", "Incident": "Incident",
		"Client": "Facts.Client Facts.ClientPort Facts.ClientAttribution Facts.Allowlist.Level Facts.Geo.City Facts.Geo.Country Facts.Geo.ASN Facts.Geo.ASOrg Facts.Geo.NetClass",
		"Method": "Request", "Host": "Request", "Path": "Request", "Query": "Request", "Protocol": "Request", "UserAgent": "Request",
		"SessionID": "Facts.Client Request Facts.Start",
		"Status":    "Status", "Rules": "WAFFindings", "Score": "WAFScore", "Outcome": "Outcome", "Mode": "Facts.Mode",
		"DurationMS": "Duration", "WAFMS": "WAFDuration", "Sampled": "Sampled", "WouldBlockReason": "WouldBlockReason",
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
