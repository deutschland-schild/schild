package waf

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/corazawaf/coraza/v3/types"

	"github.com/deutschland-schild/schild/contract/rules"
)

// Instance is a set of compiled rules that inspects requests. It never
// changes: other rules are another instance, and a request keeps the one it
// began with.
type Instance interface {
	// NewTransaction starts a transaction whose evaluation can be cancelled.
	NewTransaction() (types.Transaction, Cancel)
	// Analyze classifies the matched rules of a finished transaction.
	Analyze(mrs []types.MatchedRule) *Analysis
	// Probe runs a sample request through the rules and returns what matched
	// (FEAT-13). Nothing reaches a backend, a counter or a log.
	Probe(r *http.Request, budget time.Duration) (*Analysis, []ProbeHit, error)
}

// Cancel stops the evaluation of one transaction.
type Cancel interface {
	// Cancel requests the stop. It reports whether the evaluation was still
	// running (false after Finish).
	Cancel() bool
	// Finish disarms the checkpoints. Call it once the goroutine that evaluated
	// the transaction has stopped and before Close (Coraza logs from Close).
	Finish()
}

// ErrCancelled is the panic value that stops a cancelled evaluation. Callers
// of Instance.NewTransaction run the phases with a recover (the gate does)
// and treat the transaction as uninspected.
var ErrCancelled = errors.New("waf: evaluation cancelled")

// IsCancelled reports whether a recovered panic value is the cancellation.
func IsCancelled(v any) bool {
	err, ok := v.(error)
	return ok && errors.Is(err, ErrCancelled)
}

// Match sources: the repositories, and internal for the built-in rules
// of the engine (200000..200099).
const (
	SourceCRS      = rules.RepoCRS
	SourceLocal    = rules.RepoLocal
	SourceCrowdsec = rules.RepoCrowdsec
	SourceInternal = "internal"
)

// HubRule is one CrowdSec Hub rule of repository crowdsec loaded into the WAF
// (FEAT-02). It is the same for every AND-group: group g has the SecRule id
// BaseID+g.
type HubRule struct {
	Name    string
	Version string
	Label   string   // third-party text
	CVEs    []string // at most the 16 of the event schema
	BaseID  int
	Groups  []string // validated SecLang (contract/crowdsec, hub profile), one per group
}

// Key is the stable id of the rule in rule lists, counters and decision
// sources: the base id, the same for every group, image and update.
func (r *HubRule) Key() string { return strconv.Itoa(r.BaseID) }

// Match is one analysed rule match.
type Match struct {
	ID         int
	Source     string   // crs | local | internal | crowdsec
	Hub        *HubRule // only with source crowdsec
	Msg        string
	Severity   string // critical | error | warning | notice | ""
	Points     int
	Tags       []string
	Location   string // matchShape location, "" when not representable
	ValueLen   int
	Disruptive bool
	Exception  bool // a local exception (LocalRuleKind), not a finding
	// Counts: the match may feed behaviour counters (waf_repeat, request
	// shapes). Set by the gate from contract/rules: a crowdsec match only when
	// it really blocked, a crs or local match unless its repository detects.
	Counts bool
}

// Key is the id of a match in rule lists and counters: the base id of a hub
// rule (the same for all its groups), else the SecRule id.
func (m *Match) Key() string {
	if m.Hub != nil {
		return m.Hub.Key()
	}
	return strconv.Itoa(m.ID)
}

// ProbeHit is one place a rule matched in a sample request.
type ProbeHit struct {
	ID       int
	Variable string // e.g. ARGS_POST, REQUEST_FILENAME
	Key      string // e.g. json.components.0.updates.text, "" for a whole variable
}

// ErrProbeTimeout: the sample took longer than its budget.
var ErrProbeTimeout = errors.New("waf: sample evaluation timed out")
