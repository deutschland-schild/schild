// Package enginetest is what the tests of others need of the engine of the WAF and the inspection
// of a request (CODING_GUIDELINES.md, section 8). It lies apart from waftest, because it does not
// import the module: so packages that the module imports can use it in their tests. TEST ONLY.
package enginetest

import (
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
	"github.com/deutschland-schild/schild/gateway/feature/waf"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/engine"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal/request_inspection"
)

// WAFEngine holds the instance that runs.
type WAFEngine = engine.Engine

// WAFInstance is a compiled set of rules.
type WAFInstance = engine.Instance

// WAFInstanceConfig is what an instance is compiled from.
type WAFInstanceConfig = engine.Config

// BuildWAFInstance compiles an instance.
func BuildWAFInstance(settings WAFInstanceConfig) (*WAFInstance, error) {
	return engine.Build(settings)
}

// Inspector evaluates requests within its limits, and outlives a reload.
type Inspector = request_inspection.Inspector

// NewInspector evaluates with the instance that rules has in force.
func NewInspector(rules rulesInForce) *Inspector {
	return request_inspection.NewInspector(rules)
}

// EvalLimits bound what the evaluations may take at once.
type EvalLimits = request_inspection.EvalLimits

// RequestShape is what is known of a request before it is evaluated.
type RequestShape = request_inspection.Shape

// ProcessRequestHeaders hands connection, address and headers of a request to tx.
func ProcessRequestHeaders(tx types.Transaction, r *http.Request, clientIP string, clientPort int) {
	request_inspection.ProcessHeaders(tx, r, clientIP, clientPort)
}

// ReadRequestBody hands the body of a request to tx, and says what it was.
func ReadRequestBody(tx types.Transaction, r *http.Request, limits hard_limits.Limits) (io.Reader, request_inspection.BodyInfo, error) {
	return request_inspection.ReadBodyInfo(tx, r, limits)
}

// CrowdsecRuleSource is a crowdsec rule as the source of a decision.
func CrowdsecRuleSource(baseID int) decisions.Source {
	return request_inspection.CrowdsecSource(baseID)
}

// rulesInForce are the instance, and the clients that the operator released from its rules.
type rulesInForce interface {
	waf.WAF
	Released(client netip.Addr, source decisions.Source, now time.Time) bool
}
