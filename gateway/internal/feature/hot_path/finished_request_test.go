package hot_path

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// filledByOneFeature are the fields that only one feature has a value for. Every other
// field is one of filledByMany.
var filledByOneFeature = map[string]string{
	"RequestFacts.Geo":                           "geo",
	"RequestFacts.Allowlist":                     "allowlist",
	"FinishedRequest.WAFInspected":               "waf",
	"FinishedRequest.WAFDuration":                "waf",
	"FinishedRequest.WAFFindings":                "waf",
	"FinishedRequest.WAFRuleKeys":                "waf",
	"FinishedRequest.WAFTopRules":                "waf",
	"FinishedRequest.WAFBlockingRules":           "waf",
	"FinishedRequest.WAFCountedRules":            "waf",
	"FinishedRequest.WAFScore":                   "waf",
	"FinishedRequest.WAFTopMessage":              "waf",
	"FinishedRequest.BehaviourOverObservedLimit": "behaviour",
	"FinishedRequest.CrawlersDecided":            "crawlers",
	"FinishedRequest.HumanCheckAnswered":         "humancheck",
}

// filledByMany are the fields that the hot path fills itself, or that several stages have
// a value for.
var filledByMany = map[string][]string{
	"RequestFacts": {"Start", "EventID", "RequestID", "Website", "Mode",
		"Client", "ClientPort", "ClientAttribution", "ClientIsProxy", "PeerIsProxy"},
	"FinishedRequest": {"Facts", "Request", "Outcome", "Sources", "WouldBlockReason", "LimitCode", "NotReady", "Answered", "WaitingPage", "Panicked",
		"Incident", "IncidentJoined", "Logged", "Sampled", "Status", "Duration", "Timed", "BytesIn", "BytesOut",
		"Forwarded", "ResponseHeader", "UpstreamDuration", "UpstreamFailure", "Rechecked", "CheckedPaths"},
}

// AC-8 of RFC-0174: a field that only one feature fills carries its name as a prefix, and
// the others name no feature. A new field has to be entered in one of the lists above.
func TestFieldsNameTheirFeature(t *testing.T) {
	folders, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	// Modules of RFC-0174 that are not there yet.
	features := []string{"audit_log", "blocked_addresses", "events", "jobs", "metrics", "storage"}
	for _, folder := range folders {
		if folder.IsDir() {
			features = append(features, folder.Name())
		}
	}
	if !slices.Contains(features, "waf") {
		t.Fatalf("no features found: %v", features)
	}
	begins := func(field, feature string) bool {
		return strings.HasPrefix(strings.ToLower(field), strings.ReplaceAll(feature, "_", ""))
	}
	seen := 0
	for _, record := range []reflect.Type{reflect.TypeFor[RequestFacts](), reflect.TypeFor[FinishedRequest]()} {
		for i := range record.NumField() {
			field := record.Field(i).Name
			owner, ofOne := filledByOneFeature[record.Name()+"."+field]
			ofMany := slices.Contains(filledByMany[record.Name()], field)
			if ofOne == ofMany {
				t.Errorf("%s.%s: say in exactly one of the two lists of this test who fills it", record.Name(), field)
				continue
			}
			seen++
			if ofOne && !begins(field, owner) {
				t.Errorf("%s.%s is filled by %s alone and does not begin with its name", record.Name(), field, owner)
			}
			for _, feature := range features {
				if ofMany && begins(field, feature) {
					t.Errorf("%s.%s begins with the name of the feature %s, but not that feature alone fills it", record.Name(), field, feature)
				}
			}
		}
	}
	listed := len(filledByOneFeature)
	for _, fields := range filledByMany {
		listed += len(fields)
	}
	if seen != listed {
		t.Errorf("the lists of this test name %d fields, and there are %d", listed, seen)
	}
}

// The monitoring and the events get everything from the FinishedRequest that they get from
// the gate today. The value says from which fields, so a new field of either needs a place
// here first.
func TestFinishedRequestHasWhatListenersNeed(t *testing.T) {
	needs := map[reflect.Type]map[string]string{
		reflect.TypeFor[monitoring.Request](): {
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
		},
		reflect.TypeFor[events.Request](): {
			"RequestID": "Facts.RequestID", "Incident": "Incident",
			"Client": "Facts.Client Facts.ClientPort Facts.ClientAttribution Facts.Allowlist.Level Facts.Geo.City Facts.Geo.Country Facts.Geo.ASN Facts.Geo.ASOrg Facts.Geo.NetClass",
			"Method": "Request", "Host": "Request", "Path": "Request", "Query": "Request", "Protocol": "Request", "UserAgent": "Request",
			"SessionID": "Facts.Client Request Facts.Start",
			"Status":    "Status", "Rules": "WAFFindings", "Score": "WAFScore", "Outcome": "Outcome", "Mode": "Facts.Mode",
			"DurationMS": "Duration", "WAFMS": "WAFDuration", "Sampled": "Sampled", "WouldBlockReason": "WouldBlockReason",
		},
	}
	for record, from := range needs {
		for i := range record.NumField() {
			field := record.Field(i).Name
			if from[field] == "" {
				t.Errorf("%s.%s has no place in the FinishedRequest", record, field)
			}
			for _, path := range strings.Fields(from[field]) {
				at := reflect.TypeFor[FinishedRequest]()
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
}
