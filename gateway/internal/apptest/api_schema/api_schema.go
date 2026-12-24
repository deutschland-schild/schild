// Package api_schema checks answers in tests against the schemas of the dashboard API.
package api_schema

import (
	"bytes"
	"os"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/schema"
)

// DashboardAPI are the schemas of contracts/api/client-dashboard.openapi.yaml.
type DashboardAPI struct {
	// dependencies
	document string

	// state
	once     sync.Once
	compiler *jsonschema.Compiler
	err      error
}

// NewDashboardAPI: document is the path of the file, seen from the folder of the test.
func NewDashboardAPI(document string) *DashboardAPI { return &DashboardAPI{document: document} }

// Validate fails the test when body does not have the schema name. It skips the test in a
// checkout without the contracts.
func (a *DashboardAPI) Validate(t testing.TB, name string, body []byte) {
	t.Helper()
	a.once.Do(a.load)
	if a.err != nil {
		t.Skipf("contracts not available: %v", a.err)
	}
	s, err := a.compiler.Compile(schema.BaseURL + "api/client-dashboard.openapi.yaml#/components/schemas/" + name)
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("%s: not JSON: %s", name, body)
	}
	if err := s.Validate(v); err != nil {
		b := string(body)
		if len(b) > 2000 {
			b = b[:2000]
		}
		t.Errorf("%s does not match the contract: %v\n%s", name, err, b)
	}
}

func (a *DashboardAPI) load() {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	for rel, b := range schema.Files() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			a.err = err
			return
		}
		if err := c.AddResource(schema.BaseURL+rel, doc); err != nil {
			a.err = err
			return
		}
	}
	b, err := os.ReadFile(a.document)
	if err != nil {
		a.err = err
		return
	}
	j, err := config.YAMLToJSON(b)
	if err != nil {
		a.err = err
		return
	}
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(j))
	a.err = c.AddResource(schema.BaseURL+"api/client-dashboard.openapi.yaml", doc)
	a.compiler = c
}
