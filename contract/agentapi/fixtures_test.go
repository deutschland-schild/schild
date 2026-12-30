package agentapi_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/schema"
)

const apiDir = "../../contracts/api"

func doc(t *testing.T) (map[string]any, *jsonschema.Compiler) {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	for rel, f := range schema.Files() {
		d, _ := jsonschema.UnmarshalJSON(bytes.NewReader(f))
		if err := c.AddResource(schema.BaseURL+rel, d); err != nil {
			t.Fatal(err)
		}
	}
	var agent map[string]any
	for _, name := range []string{"client-dashboard.openapi.yaml", "gateway-agent.openapi.yaml"} {
		b, err := os.ReadFile(filepath.Join(apiDir, name))
		if err != nil {
			t.Skipf("contracts/api not present: %v", err)
		}
		j, err := config.YAMLToJSON(b)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := jsonschema.UnmarshalJSON(bytes.NewReader(j))
		if err := c.AddResource(schema.BaseURL+"api/"+name, d); err != nil {
			t.Fatal(err)
		}
		if name == "gateway-agent.openapi.yaml" {
			_ = json.Unmarshal(j, &agent)
		}
	}
	return agent, c
}

// TestFixturesRoundTrip: the agent fixtures of events and incidents decode
// into the Go types without unknown fields and encode back to valid documents.
func TestFixturesRoundTrip(t *testing.T) {
	_, c := doc(t)
	for file, tc := range map[string]struct {
		schema string
		proto  any
	}{
		"listAgentEvents": {"AgentEventPage", agentapi.EventPage{}}, "getAgentEvent": {"AgentEvent", agentapi.Event{}},
		"listAgentIncidents": {"AgentIncidentPage", agentapi.IncidentPage{}}, "getAgentIncident": {"AgentIncident", agentapi.Incident{}},
		// v0.5 (MVP-22)
		"queryRequests": {"AgentRequestPage", agentapi.RequestPage{}}, "getRequestContext": {"AgentRequestContext", agentapi.RequestContext{}},
		// D42
		"createAgentBlock": {"AgentBlockResult", agentapi.BlockResult{}}, "createAgentBlock.would-block": {"AgentBlockResult", agentapi.BlockResult{}},
	} {
		raw, err := os.ReadFile(filepath.Join(apiDir, "fixtures", "agent", file+".json"))
		if err != nil {
			t.Fatal(err)
		}
		v := reflect.New(reflect.TypeOf(tc.proto)).Interface()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		out, _ := json.Marshal(v)
		sch, err := c.Compile(schema.BaseURL + "api/gateway-agent.openapi.yaml#/components/schemas/" + tc.schema)
		if err != nil {
			t.Fatal(err)
		}
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(out))
		if err := sch.Validate(inst); err != nil {
			t.Errorf("%s: %v", file, err)
		}
		var a, b any
		_ = json.Unmarshal(raw, &a)
		_ = json.Unmarshal(out, &b)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: round trip differs\n%s\n%s", file, raw, out)
		}
	}
	// Generated values validate too.
	key := []byte("0123456789abcdef0123456789abcdef")
	ip := netip.MustParseAddr("198.51.100.7")
	ev := agentapi.Event{ID: "6f1c2b7e-1d4a-4c8e-9b2f-6a5d4e3c2b16", Time: "2026-10-28T12:00:00Z", Type: "schild.request.evaluated.v1", Outcome: "would_block",
		ClientPseudonym: agentapi.ClientPseudonym(key, ip), ClientNet: agentapi.ClientNet(ip), Path: agentapi.Sanitize("/?q=<script>\n", agentapi.MaxPath), Host: agentapi.Sanitize("verein.example", agentapi.MaxHost)}
	b, _ := json.Marshal(ev)
	sch, _ := c.Compile(schema.BaseURL + "api/gateway-agent.openapi.yaml#/components/schemas/AgentEvent")
	inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err := sch.Validate(inst); err != nil {
		t.Errorf("generated event: %v\n%s", err, b)
	}
	ev.Path = "/a\nb"
	b, _ = json.Marshal(ev)
	inst, _ = jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if sch.Validate(inst) == nil {
		t.Error("unsanitised control character accepted")
	}
}
