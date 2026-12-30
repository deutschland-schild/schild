// Package rule_vectors runs the golden vectors of contract/rules (rule-effect.schema.json) for the
// tools that check them. It is a package of its own because one of them asks the agent API, which
// knows the rules itself.
package rule_vectors

import (
	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/jsonx"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/schema"
)

// Schema is the name of the vector input schema.
const Schema = "rule-effect"

// MaxInputBytes of a rule-effect vector.
const MaxInputBytes = 4 << 10

// AgentWrite is the verdict on a token for a write of the agent API.
type AgentWrite struct {
	Allowed bool   `json:"allowed"`
	Status  int    `json:"status"`
	Code    string `json:"code,omitempty"`
}

// CheckAgentWrite applies the scope rule of a write operation to a token that
// already authenticated: rules:write may change repositories and disable
// rules (D89: there are no approvals any more).
func CheckAgentWrite(scope, operation string) AgentWrite {
	if agentapi.AllowsWrite(scope, operation) {
		return AgentWrite{Allowed: true, Status: 200}
	}
	return AgentWrite{Status: 403, Code: agentapi.CodeScopeRequired}
}

// RunVector runs one rule-effect input (rule-effect.schema.json).
func RunVector(raw []byte) (any, error) {
	if len(raw) > MaxInputBytes {
		return nil, contract.Errf(contract.CodeOversize, "%d bytes > %d", len(raw), MaxInputBytes)
	}
	v, err := jsonx.ParseObject(raw)
	if err != nil {
		return nil, contract.Errf(contract.CodeMalformed, "%v", err)
	}
	if err := schema.Validate(Schema, v); err != nil {
		return nil, err
	}
	str := func(k string) string { s, _ := v[k].(string); return s }
	enforcementMode := func(k string) rules.EnforcementMode { s, _ := rules.ParseEnforcementMode(str(k)); return s } // the schema knows the modes
	level := func(k string) allow.Level { l, _ := allow.ParseLevel(str(k)); return l }
	flag := func(k string) bool { b, _ := v[k].(bool); return b }
	num := func(k string) int64 {
		x, ok := v[k].(interface{ Int64() (int64, error) })
		if !ok {
			return 0
		}
		i, _ := x.Int64()
		return i
	}
	by := func(k string) author.Kind { kind, _ := author.ParseKind(str(k)); return kind } // the schema knows them
	in := func() rules.Input {
		origin, _ := rules.ParseOrigin(str("origin")) // the schema knows them
		return rules.Input{Mode: str("mode"), EnforcementMode: enforcementMode("enforcement_mode"), Origin: origin, Disabled: flag("disabled"), DisabledBy: by("disabled_by"),
			SettlingUntil: num("settling_until"), Now: num("now")}
	}
	switch str("op") {
	case "effect":
		return rules.Compute(in()), nil
	case "request":
		return rules.Apply(rules.Compute(in()), rules.Request{SiteMode: str("site_mode"), Allow: level("allow"), Excepted: flag("excepted")}), nil
	case "repository":
		return rules.EffectOfRepository(enforcementMode("enforcement_mode"), str("mode")), nil
	case "switch":
		repository, err := rules.ParseRepository(str("repository"))
		if err != nil {
			return nil, contract.Errf(contract.CodeSchema, "repository: %v", err)
		}
		return rules.ApplySwitch(repository, enforcementMode("config"), enforcementMode("overlay"), by("overlay_by"), enforcementMode("requested"), by("actor"), flag("reset")), nil
	case "agent_write":
		return CheckAgentWrite(str("scope"), str("operation")), nil
	}
	return nil, contract.Errf(contract.CodeSchema, "unknown op %v", v["op"])
}
