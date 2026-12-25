// Package decisions has the values that say who decided about a request or a client.
package decisions

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"strings"
)

// Source is who decided: a rule repository, a scenario, a rate limit, an agent, a person at
// the dashboard. An incident, a block and an exception name the same sources, so they can be
// compared.
//
// As text it is the kind, and with an ID "<kind>:<id>", such as "behaviour:login_bruteforce".
// It reads every text, also a kind that only another version knows: incidents are kept for
// long, and blocks come from other gateways of the group. The zero value is no source.
type Source struct{ kind, id string }

// The kinds more than one feature asks for. Those of a single feature lie there (NewSource).
const (
	kindBehaviour = "behaviour"
	kindRateLimit = "ratelimit"
	kindAgent     = "agent"
	kindDashboard = "dashboard"
	kindCrowdSec  = "crowdsec"
	kindLimit     = "limit"
)

// The sources without an ID.
var (
	CRS       = Source{kind: "crs"}
	Local     = Source{kind: "local"} // the operator's own rules
	Dashboard = Source{kind: kindDashboard}
	// AnyBehaviour and AnyRateLimit stand in an exception for every scenario and every limit.
	AnyBehaviour = Source{kind: kindBehaviour}
	AnyRateLimit = Source{kind: kindRateLimit}
	// DistributedShape is the defence against many clients that send the same shape of request.
	DistributedShape = Source{"distributed", "shape"}
	// AnyLimit is a hard limit of a request nobody named.
	AnyLimit = Source{kind: kindLimit}
)

// NewSource is a source of a kind that only its own feature knows, such as crawler:bot.
func NewSource(kind, id string) Source { return Source{kind: kind, id: id} }

// Behaviour is a scenario of the behaviour rules.
func Behaviour(scenario string) Source { return Source{kindBehaviour, scenario} }

// RateLimit is a rate limit with its ID.
func RateLimit(limitID string) Source { return Source{kindRateLimit, limitID} }

// Agent is an agent with the ID of its token.
func Agent(tokenID string) Source { return Source{kindAgent, tokenID} }

// CrowdSec is a rule of the CrowdSec hub with its base ID.
func CrowdSec(baseID string) Source { return Source{kindCrowdSec, baseID} }

// Limit is a hard limit of a request with its code, such as too_many_args.
func Limit(code string) Source { return Source{kindLimit, code} }

// ParseSource is for text from outside. JSON and the database call it by themselves.
func ParseSource(text string) Source {
	kind, id, _ := strings.Cut(text, ":")
	return Source{kind, id}
}

func (s Source) String() string {
	if s.id == "" {
		return s.kind
	}
	return s.kind + ":" + s.id
}

// IsZero reports whether there is no source. JSON leaves such a field out with omitzero.
func (s Source) IsZero() bool { return s == Source{} }

// Compare orders sources like their text.
func (s Source) Compare(other Source) int { return strings.Compare(s.String(), other.String()) }

// Covers: other is this source, or this one is the kind without an ID, which stands for all of
// its kind.
func (s Source) Covers(other Source) bool {
	return s == other || s.id == "" && s.kind == other.kind
}

// Scenario is that of a behaviour source, "" for every other one.
func (s Source) Scenario() string { return s.idOf(kindBehaviour) }

// TokenID is that of the token of an agent, "" for every other source.
func (s Source) TokenID() string { return s.idOf(kindAgent) }

func (s Source) idOf(kind string) string {
	if s.kind != kind {
		return ""
	}
	return s.id
}

func (s Source) IsBehaviour() bool { return s.kind == kindBehaviour }

func (s Source) IsAgent() bool { return s.kind == kindAgent }

// IsManual: a person or an agent decided, not the gateway by itself.
func (s Source) IsManual() bool { return s.kind == kindAgent || s == Dashboard }

// IsLimit: a hard limit of a request decided, and no rule.
func (s Source) IsLimit() bool { return s.kind == kindLimit }

// SetsBlocks: the source is one that blocks a client for a time.
func (s Source) SetsBlocks() bool { return s.IsBehaviour() || s.IsManual() }

func (s Source) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Source) UnmarshalText(text []byte) error {
	*s = ParseSource(string(text))
	return nil
}

// Sources are the ones that decided together. The database keeps them as a JSON array of texts.
type Sources []Source

func (s Sources) Value() (driver.Value, error) {
	if len(s) == 0 {
		return "[]", nil
	}
	column, err := json.Marshal(s)
	return string(column), err
}

func (s *Sources) Scan(column any) error {
	text, ok := column.(string)
	if !ok {
		return fmt.Errorf("a list of sources is text, not %T", column)
	}
	*s = Sources{}
	if text == "" { // the default of the column
		return nil
	}
	return json.Unmarshal([]byte(text), s)
}

func (s Source) Value() (driver.Value, error) { return s.String(), nil }

func (s *Source) Scan(column any) error {
	text, ok := column.(string)
	if !ok {
		return fmt.Errorf("a source is text, not %T", column)
	}
	*s = ParseSource(text)
	return nil
}
