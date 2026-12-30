package hot_path

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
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
