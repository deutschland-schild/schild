package modules

import (
	"context"
	"net/netip"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// What the agent API needs from features that are no modules yet.

// ForAgentAPI is what the app does for the agent API in place of features that
// are no modules yet: the rule exceptions and the settings of the gate. TEMPORARY (RFC-0153, phase 4), as ForIntegrationAPI.
type ForAgentAPI struct {
	// Mode is the mode the gate runs in.
	Mode func() string
	// EvalLimits are the WAF evaluations at once and how long one waits for its
	// turn.
	EvalLimits func() (maxConcurrent int, queueWait time.Duration)
	// ConfigVersion is the hash of schild.yaml and rules.d as loaded.
	ConfigVersion func() string
	// OwnAddresses returns the test for clients nobody may block: true when the
	// key shares an address with the allowlist, a trusted proxy or this host. It
	// reads the addresses of this host once, so ask one test for many keys.
	OwnAddresses func() func(client netip.Prefix) bool
	// Released: the operator released this client with an exception that runs.
	Released func(client netip.Addr) bool
	// FlushIncidents stores the incidents that ForBehaviour.Incident queued, until
	// ctx ends.
	FlushIncidents func(ctx context.Context)
	Exceptions     AgentExceptions
}

// AgentExceptions are the rule exceptions (ADR-0006) as a token of the agent API
// reads and changes them.
type AgentExceptions struct {
	List   func(ctx context.Context) []contractapi.RuleException
	Create func(ctx context.Context, req contractapi.ExceptionRequest, tokenID, label string) (contractapi.RuleException, error)
	// Remove reports false for an unknown key or a rule the exception does
	// not hold. With rules it takes only those out (ADR-0006).
	Remove func(ctx context.Context, key string, rules []string, reason, tokenID, label string) (bool, error)
}
