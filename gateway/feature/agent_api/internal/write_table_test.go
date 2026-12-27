//go:build !release

package internal_test

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	agent_api "github.com/deutschland-schild/schild/gateway/feature/agent_api/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// oldPostWrite is the list of POST writes as it was before a module said for each
// of its routes whether it writes.
func oldPostWrite(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/agent/v0/"), "/")
	if slices.Contains(parts, "") {
		return false
	}
	switch {
	case len(parts) == 1:
		return parts[0] == "blocks" || parts[0] == "exceptions" || parts[0] == "crawlers"
	case len(parts) == 2 && parts[0] == "firewall":
		return parts[1] == "sync"
	case len(parts) == 3 && parts[0] == "exceptions":
		return parts[2] == "remove"
	case len(parts) == 3 && parts[0] == "incidents":
		return parts[2] == "lift"
	case len(parts) == 3 && parts[0] == "rule-repositories":
		return parts[2] == "sync" || parts[2] == "reset"
	}
	return false
}

// Every operation of the OpenAPI document, and every other method on its path, is
// a write exactly when it was one before, with the same operation. What a module
// says of its routes agrees with contractapi.WriteOperations.
func TestWritesAreTheSameAsBefore(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(contractapi.OpenAPI, &doc); err != nil || len(doc.Paths) == 0 {
		t.Fatalf("OpenAPI document: %v", err)
	}
	for _, without := range []string{"", "schild.crawlers"} {
		s := serverOf(apptest.New(t, apptest.Options{Without: without}))
		seen := map[string]bool{}
		for path, methods := range doc.Paths {
			for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
				var o struct {
					ID string `json:"operationId"`
				}
				if raw, ok := methods[strings.ToLower(method)]; ok {
					if err := json.Unmarshal(raw, &o); err != nil {
						t.Fatal(err)
					}
				}
				_, writes := contractapi.WriteOperations[o.ID]
				full := "/agent/v0" + strings.NewReplacer("{", "", "}", "").Replace(path)
				got, op := agent_api.WriteOf(s, httptest.NewRequest(method, full, nil))
				if got != writes || method == "POST" && got != oldPostWrite(full) {
					t.Errorf("without %q: %s %s (%s) is a write: %v, before %v", without, method, path, o.ID, got, writes)
				}
				if writes {
					seen[o.ID] = true
					if op != o.ID {
						t.Errorf("without %q: %s %s is the write %q, want %q", without, method, path, op, o.ID)
					}
				}
			}
		}
		for op := range contractapi.WriteOperations {
			if !seen[op] {
				t.Errorf("the document has no path for %s", op)
			}
		}
		// Paths next to a route are what they were, too.
		for _, path := range []string{"/crawlers/", "/crawlers/.", "/./crawlers", "//crawlers", "/x/../crawlers", "/crawlers/shop", "/blocks/", "/rules/test", "/portal-keys"} {
			if got, _ := agent_api.WriteOf(s, httptest.NewRequest("POST", "http://127.0.0.1/agent/v0"+path, nil)); got != oldPostWrite("/agent/v0"+path) {
				t.Errorf("without %q: POST %s is a write: %v", without, path, got)
			}
		}
	}
}
