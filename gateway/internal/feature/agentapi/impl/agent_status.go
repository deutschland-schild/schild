package impl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// agentStatus is the answer of getAgentStatus.
type agentStatus struct {
	NodeName string                `json:"node_name"`
	Overview any                   `json:"overview"`
	Settings agentSettings         `json:"settings"`
	Token    contractapi.TokenInfo `json:"token"`
}

// agentSettings are AgentSettings of the OpenAPI document, and the types below its parts.
type agentSettings struct {
	Profile          string             `json:"profile"`
	ConfigSHA256     string             `json:"config_sha256"`
	Retention        retentionSettings  `json:"retention"`
	WAF              wafSettings        `json:"waf"`
	Behaviour        behaviourSettings  `json:"behaviour"`
	Monitoring       monitoringSettings `json:"monitoring"`
	AllowlistEntries int                `json:"allowlist_entries"`
}

type retentionSettings struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
}

// wafSettings has the limits the gate works with, not those of schild.yaml.
type wafSettings struct {
	CRSEnabled              bool `json:"crs_enabled"`
	ParanoiaLevel           int  `json:"paranoia_level"`
	InboundAnomalyThreshold int  `json:"inbound_anomaly_threshold"`
	EvalTimeoutMS           int  `json:"eval_timeout_ms"`
	MaxConcurrentEvals      int  `json:"max_concurrent_evals"`
	QueueWaitMS             int  `json:"queue_wait_ms"`
}

type behaviourSettings struct {
	Scenarios            map[string]string `json:"scenarios"`
	ScenariosRecommended map[string]string `json:"scenarios_recommended"`
	RateLimits           int               `json:"rate_limits"`
	LearningUntil        *string           `json:"learning_until,omitempty"`
}

type monitoringSettings struct {
	Enabled bool            `json:"enabled"`
	Host    bool            `json:"host"`
	Keep    monitoring.Keep `json:"keep"`
}

func (s *AgentAPIService) getStatus(w http.ResponseWriter, r *http.Request) {
	call := r.Context().Value(agentCallKey{}).(*agentCall)
	token := call.token
	var overview any // null without the dashboard, whose page it is
	if s.pages != nil {
		overview = s.pages.OverviewPage(r.Context())
	}
	writeJSON(w, agentStatus{NodeName: s.cfg().NodeName, Overview: overview, Settings: s.settings(r.Context()),
		Token: contractapi.TokenInfo{ID: token.ID, Scope: token.Scope, Label: token.Label, ExpiresAt: formatTime(token.Expires)}})
}

func (s *AgentAPIService) settings(ctx context.Context) agentSettings {
	c, keep := s.cfg(), s.storage.Retention()
	crsState, crs := waf.CRSInForce(s.wafRules)
	slots := s.inspections.EvaluationSlots()
	allowed, _ := s.store.ListAllow(ctx)
	return agentSettings{
		Profile: profileOf(c), ConfigSHA256: s.configVersion(),
		Retention: retentionSettings{RawIPDays: keep.RawIPDays, EventsDays: keep.EventsDays, MaxSizeMB: keep.MaxSizeMB, SummariesDays: keep.SummariesDays},
		WAF: wafSettings{CRSEnabled: crsState != rules.StateOff, ParanoiaLevel: crs.ParanoiaLevel, InboundAnomalyThreshold: crs.InboundAnomalyThreshold,
			EvalTimeoutMS: int(slots.Timeout / time.Millisecond), MaxConcurrentEvals: max(1, slots.Most), QueueWaitMS: max(1, int(slots.QueueWait/time.Millisecond))},
		Behaviour:        s.behaviourSettings(),
		Monitoring:       monitoringSettings{Enabled: s.monitoringSettings.Enabled, Host: s.monitoringSettings.Host, Keep: s.monitoringSettings.Keep},
		AllowlistEntries: len(allowed),
	}
}

func (s *AgentAPIService) configVersion() string {
	if s.wafRules == nil {
		return ConfigVersion(s.core.SchildYAML(), "")
	}
	return ConfigVersion(s.core.SchildYAML(), s.wafRules.LocalRulesText())
}

// ConfigVersion is the hash of schild.yaml and rules.d as loaded (ADR-0003).
func ConfigVersion(schildYAML []byte, localRules string) string {
	sum := sha256.New()
	sum.Write(schildYAML)
	sum.Write([]byte{0})
	sum.Write([]byte(localRules))
	return hex.EncodeToString(sum.Sum(nil))
}

// behaviourSettings says off for every scenario in a build without the module: nothing
// applies them there.
func (s *AgentAPIService) behaviourSettings() behaviourSettings {
	out := behaviourSettings{Scenarios: map[string]string{}, ScenariosRecommended: maps.Clone(config.ScenarioRecommended)}
	if s.behaviourRules == nil {
		for _, id := range config.ScenarioIDs {
			out.Scenarios[id] = config.BehaviourOff
		}
		return out
	}
	in := s.behaviourRules.Settings()
	for _, id := range config.ScenarioIDs {
		out.Scenarios[id] = in.Scenarios.Get(id).Mode
	}
	out.RateLimits = len(in.RateLimits)
	return out
}

func profileOf(c *config.Site) string {
	if c.Profile == "test" {
		return "test"
	}
	return "production"
}
