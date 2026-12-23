package impl

import (
	"context"
	"maps"
	"net/http"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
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
	c := s.cfg()
	maxEvals, queueWait := s.core.ForAgentAPI.EvalLimits()
	allowed, _ := s.store.ListAllow(ctx)
	scenarios, counting := c.Behaviour.Scenarios, monitoring.SettingsOf(s.core)
	return agentSettings{
		Profile: profileOf(c), ConfigSHA256: s.core.ForAgentAPI.ConfigVersion(),
		Retention: retentionSettings{RawIPDays: c.Retention.RawIPDays, EventsDays: c.Retention.EventsDays, MaxSizeMB: c.Retention.MaxSizeMB, SummariesDays: c.Retention.SummariesDays},
		WAF: wafSettings{CRSEnabled: c.Rules.CRS.State != rules.StateOff, ParanoiaLevel: c.Rules.CRS.ParanoiaLevel, InboundAnomalyThreshold: c.Rules.CRS.InboundAnomalyThreshold,
			EvalTimeoutMS: c.WAF.EvalTimeoutMS, MaxConcurrentEvals: max(1, maxEvals), QueueWaitMS: max(1, int(queueWait/time.Millisecond))},
		Behaviour: behaviourSettings{Scenarios: scenarioModes(map[string]string{"login_bruteforce": scenarios.LoginBruteforce.Mode, "credential_stuffing": scenarios.CredentialStuffing.Mode,
			"path_probing": scenarios.PathProbing.Mode, "aggressive_crawl": scenarios.AggressiveCrawl.Mode, "waf_repeat": scenarios.WAFRepeat.Mode}), ScenariosRecommended: maps.Clone(config.ScenarioRecommended),
			RateLimits: len(c.Behaviour.RateLimits)},
		Monitoring:       monitoringSettings{Enabled: counting.Enabled, Host: counting.Host, Keep: counting.Keep},
		AllowlistEntries: len(allowed),
	}
}

func scenarioModes(m map[string]string) map[string]string {
	for k, v := range m {
		if v != config.BehaviourOff && v != config.BehaviourObserve && v != config.BehaviourBlock {
			delete(m, k)
		}
	}
	return m
}

func profileOf(c *config.Site) string {
	if c.Profile == "test" {
		return "test"
	}
	return "production"
}
