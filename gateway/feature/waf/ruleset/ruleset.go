package ruleset

import (
	"errors"
	"strconv"
	"strings"

	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/rules"
)

// Errors of the registry; the APIs map them to problem codes.
var (
	// ErrNotSupported: the repository has no such operation (sync of crs,
	// reset of crs and local).
	ErrNotSupported = errors.New("ruleset: not supported by this repository")
	// ErrNotFound: no such repository or rule.
	ErrNotFound = errors.New("ruleset: not found")
	// ErrSetInConfig: the config sets the value, so it can only be changed there.
	ErrSetInConfig = errors.New("ruleset: set in the config")
	// ErrConfigLimit: the rule is disabled in the config and only the config
	// can enable it.
	ErrConfigLimit = errors.New("ruleset: disabled in the config")
	// ErrInvalid: a mode outside off, detect and block.
	ErrInvalid = errors.New("ruleset: invalid value")
	// ErrBusy: the other repositories kept changing the WAF while a build ran.
	ErrBusy = errors.New("ruleset: other rule changes kept running, try again")
)

// SyncError is a refused sync of local: the running rules stay. Code is the
// refusal code of schild.rule.repository_updated.v1.
type SyncError struct {
	Code string
	Err  error
}

func (e *SyncError) Error() string { return "rules.d: " + e.Err.Error() }
func (e *SyncError) Unwrap() error { return e.Err }

// Codes of a refused sync of local.
const (
	CodeDirMissing    = "dir_missing"
	CodeReadFailed    = "read_failed"
	CodeIDRange       = "id_range"
	CodeCompileFailed = "compile_failed"
)

// SyncResult is what a sync did.
type SyncResult struct {
	Rules     int
	Unchanged bool
}

// Actor is who writes: the dashboard or an agent with its token.
type Actor struct {
	Kind    author.Kind // author.Dashboard or author.Agent
	TokenID string
	Label   string
}

// Owner is who set the overlay value of a repository's mode.
type Owner struct {
	By      author.Kind `json:"by"`
	At      string      `json:"at"`
	TokenID string      `json:"token_id,omitempty"`
	Label   string      `json:"label,omitempty"`
}

// TokenRef names an agent token in the APIs.
type TokenRef struct {
	TokenID string `json:"token_id"`
	Label   string `json:"label"`
}

// Counts of a repository.
type Counts struct {
	Rules    int `json:"rules"`
	Disabled int `json:"disabled"`
	Settling int `json:"settling"`
	Skipped  int `json:"skipped"`
}

// RepositoryView is the RuleRepository of both APIs.
type RepositoryView struct {
	ID           rules.Repository      `json:"id"`
	Name         string                `json:"name"`
	Mode         rules.EnforcementMode `json:"mode"`
	ConfigMode   rules.EnforcementMode `json:"config_mode"`
	ModeSource   author.Kind           `json:"mode_source"`
	ModeSetAt    *string               `json:"mode_set_at,omitempty"`
	ModeSetBy    *TokenRef             `json:"mode_set_by,omitempty"`
	Differs      bool                  `json:"differs"`
	Effect       rules.Effect          `json:"effect"`
	LimitedBy    rules.Limit           `json:"limited_by,omitzero"`
	Origin       string                `json:"origin"`
	Counts       Counts                `json:"counts"`
	LastChangeAt *string               `json:"last_change_at,omitempty"`
	Licence      string                `json:"licence,omitempty"`
	// Websites that set a mode of their own in the Caddyfile (FEAT-02, FEAT-04).
	Websites []WebsiteEnforcementMode `json:"websites,omitempty"`
	CRS      *CRSInfo                 `json:"crs,omitempty"`
	Crowdsec *CrowdsecInfo            `json:"crowdsec,omitempty"`
	Local    *LocalInfo               `json:"local,omitempty"`
}

// WebsiteEnforcementMode is the mode one website sets for a repository
// (RuleRepositoryWebsite), and what the repository does there.
type WebsiteEnforcementMode struct {
	Website string                `json:"website"`
	Mode    rules.EnforcementMode `json:"mode"`
	Effect  rules.Effect          `json:"effect"`
}

// RepositoryList is the answer of listRuleRepositories.
type RepositoryList struct {
	Items []RepositoryView `json:"items"`
}

// CRSInfo is the crs object of a RuleRepository.
type CRSInfo struct {
	ParanoiaLevel           int `json:"paranoia_level"`
	InboundAnomalyThreshold int `json:"inbound_anomaly_threshold"`
	// The values of the config or their defaults: what holds without the
	// dashboard (FEAT-02).
	ConfigParanoiaLevel           int `json:"config_paranoia_level"`
	ConfigInboundAnomalyThreshold int `json:"config_inbound_anomaly_threshold"`
	// Fixed are the keys of the values the config sets: they can only be changed there.
	Fixed             []string `json:"fixed"`
	LivewireException bool     `json:"livewire_exception"`
	Version           string   `json:"version"`
	// RulesPerLevel says how many rules run at the paranoia levels 1 to 4, the disabled ones
	// included.
	RulesPerLevel [4]int `json:"rules_per_level"`
}

// CRSSettings are the values of the crs repository the dashboard sets
// (FEAT-02). Zero: not set, the config or the built-in default holds.
type CRSSettings struct {
	ParanoiaLevel           int
	InboundAnomalyThreshold int
}

// AuditState is what rule_repository.sync and rule_repository.reset record
// of a repository: the set it runs and how many rules that set loaded.
func (v RepositoryView) AuditState() map[string]any {
	m := map[string]any{"rules_loaded": v.Counts.Rules}
	if v.Crowdsec != nil {
		m["set"] = v.Crowdsec.SetSource
	}
	return m
}

// SettingsPatch is the body of updateRuleRepositorySettings. A field left
// out falls back to the config or the built-in default.
type SettingsPatch struct {
	ParanoiaLevel           *int `json:"paranoia_level,omitempty"`
	InboundAnomalyThreshold *int `json:"inbound_anomaly_threshold,omitempty"`
}

// Check returns the settings of the body; field names the first value
// outside the bounds of the config schema.
func (p SettingsPatch) Check() (s CRSSettings, field string) {
	if p.ParanoiaLevel != nil {
		if *p.ParanoiaLevel < 1 || *p.ParanoiaLevel > 4 {
			return s, "paranoia_level"
		}
		s.ParanoiaLevel = *p.ParanoiaLevel
	}
	if p.InboundAnomalyThreshold != nil {
		if *p.InboundAnomalyThreshold < 1 || *p.InboundAnomalyThreshold > 100 {
			return s, "inbound_anomaly_threshold"
		}
		s.InboundAnomalyThreshold = *p.InboundAnomalyThreshold
	}
	return s, ""
}

// LocalInfo is the local object of a RuleRepository.
type LocalInfo struct {
	Dir          string      `json:"dir"`
	Files        []LocalFile `json:"files"`
	LastReloadAt *string     `json:"last_reload_at,omitempty"`
	LastError    string      `json:"last_error,omitempty"`
}

// LocalFile is one file of rules.d.
type LocalFile struct {
	Name  string `json:"name"`
	Rules int    `json:"rules"`
}

// RepositoryPatch is the body of updateRuleRepository: exactly one of mode
// and reset_mode.
type RepositoryPatch struct {
	Mode      *string `json:"mode,omitempty"`
	ResetMode *bool   `json:"reset_mode,omitempty"`
}

// Check returns the requested mode or the reset; ok is false for a body the
// contract does not allow.
func (p RepositoryPatch) Check() (mode rules.EnforcementMode, reset, ok bool) {
	switch {
	case p.Mode != nil && p.ResetMode == nil:
		mode, err := rules.ParseEnforcementMode(*p.Mode)
		return mode, false, err == nil
	case p.Mode == nil && p.ResetMode != nil && *p.ResetMode:
		return rules.EnforcementMode{}, true, true
	}
	return rules.EnforcementMode{}, false, false
}

// Filter of the rule list.
type Filter struct {
	Repository rules.Repository // none: every one
	Status     rules.Status     // none: every one
}

// Rule is one rule of the APIs.
type Rule struct {
	Repository    rules.Repository `json:"repository"`
	ID            string           `json:"id"`
	Name          string           `json:"name,omitempty"`
	Msg           string           `json:"msg,omitempty"`
	Version       string           `json:"version,omitempty"`
	Origin        rules.Origin     `json:"origin"`
	Status        rules.Status     `json:"status"`
	Effect        rules.Effect     `json:"effect"`
	LimitedBy     rules.Limit      `json:"limited_by,omitzero"`
	DisabledBy    author.Kind      `json:"disabled_by,omitzero"`
	Hits24h       int64            `json:"hits_24h"`
	MatchShare24h *float64         `json:"match_share_24h,omitempty"`
	ParanoiaLevel int              `json:"paranoia_level,omitempty"`
	Crowdsec      *CrowdsecRule    `json:"crowdsec,omitempty"`
}

// RuleDetail is one rule with its SecLang and the decisions on it.
type RuleDetail struct {
	Rule
	SecLang   string     `json:"seclang,omitempty"`
	File      string     `json:"file,omitempty"`
	Decisions []Decision `json:"decisions,omitempty"`
}

// DecisionDisabled is the kind of the decision that switches a rule off.
const DecisionDisabled = "disabled"

// RuleDecisionKey is the key a change of a decision about a rule is told under
// (store.OnChange).
func RuleDecisionKey(repository, rule, kind string) string {
	return "rule_decisions/" + repository + "/" + rule + "/" + kind
}

// Decision is a decision on a rule in the APIs.
type Decision struct {
	Kind    string      `json:"kind"`
	Version string      `json:"version,omitempty"`
	By      author.Kind `json:"by"`
	Token   *TokenRef   `json:"token,omitempty"`
	Note    string      `json:"note,omitempty"`
	At      string      `json:"at,omitempty"`
}

// RulePage is one page of listRules.
type RulePage struct {
	Items      []Rule  `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// RulePatch is the body of updateRule.
type RulePatch struct {
	Disabled *bool  `json:"disabled"`
	Note     string `json:"note,omitempty"`
}

// MaxNote bounds the note of a decision.
const MaxNote = 500

// errCursor: a cursor that is not one of this list.
var errCursor = errors.New("ruleset: bad cursor")

// Page cuts one page of limit rules at cursor ("" or "o<offset>").
func Page(items []Rule, cursor string, limit int) (RulePage, error) {
	off := 0
	if cursor != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(cursor, "o"))
		if err != nil || n < 0 || !strings.HasPrefix(cursor, "o") {
			return RulePage{}, errCursor
		}
		off = n
	}
	page := RulePage{Items: []Rule{}}
	if off < len(items) {
		end := min(off+limit, len(items))
		page.Items = append(page.Items, items[off:end]...)
		if end < len(items) {
			c := "o" + strconv.Itoa(end)
			page.NextCursor = &c
		}
	}
	return page, nil
}
