package impl

import (
	"context"
	"maps"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/rules"
)

// Settings are the read-only AgentSettings.
type Settings struct {
	Profile          string            `json:"profile"`
	ConfigSHA256     string            `json:"config_sha256"`
	Retention        RetentionSettings `json:"retention"`
	WAF              WAFSettings       `json:"waf"`
	Behaviour        BehaviourSettings `json:"behaviour"`
	Monitoring       MonitorSettings   `json:"monitoring"`
	AllowlistEntries int               `json:"allowlist_entries"`
}

// RetentionSettings of AgentSettings.
type RetentionSettings struct {
	RawIPDays     int `json:"raw_ip_days"`
	EventsDays    int `json:"events_days"`
	MaxSizeMB     int `json:"max_size_mb"`
	SummariesDays int `json:"summaries_days"`
}

// WAFSettings of AgentSettings (effective evaluation limits).
type WAFSettings struct {
	CRSEnabled              bool `json:"crs_enabled"`
	ParanoiaLevel           int  `json:"paranoia_level"`
	InboundAnomalyThreshold int  `json:"inbound_anomaly_threshold"`
	EvalTimeoutMS           int  `json:"eval_timeout_ms"`
	MaxConcurrentEvals      int  `json:"max_concurrent_evals"`
	QueueWaitMS             int  `json:"queue_wait_ms"`
}

// BehaviourSettings of AgentSettings.
type BehaviourSettings struct {
	Scenarios            map[string]string `json:"scenarios"`
	ScenariosRecommended map[string]string `json:"scenarios_recommended"`
	RateLimits           int               `json:"rate_limits"`
	LearningUntil        *string           `json:"learning_until,omitempty"`
}

// MonitorSettings of AgentSettings.
type MonitorSettings struct {
	Enabled bool                  `json:"enabled"`
	Host    bool                  `json:"host"`
	Keep    config.MonitoringKeep `json:"keep"`
}

func (s *AgentAPIService) settings(ctx context.Context) Settings {
	c := s.cfg()
	maxEvals, queueWait := s.core.ForAgentAPI.EvalLimits()
	allow, _ := s.St.ListAllow(ctx)
	sc := c.Behaviour.Scenarios
	return Settings{
		Profile: profileOf(c), ConfigSHA256: s.core.ForAgentAPI.ConfigVersion(),
		Retention: RetentionSettings{RawIPDays: c.Retention.RawIPDays, EventsDays: c.Retention.EventsDays, MaxSizeMB: c.Retention.MaxSizeMB, SummariesDays: c.Retention.SummariesDays},
		WAF: WAFSettings{CRSEnabled: c.Rules.CRS.State != rules.StateOff, ParanoiaLevel: c.Rules.CRS.ParanoiaLevel, InboundAnomalyThreshold: c.Rules.CRS.InboundAnomalyThreshold,
			EvalTimeoutMS: c.WAF.EvalTimeoutMS, MaxConcurrentEvals: max(1, maxEvals), QueueWaitMS: max(1, int(queueWait/time.Millisecond))},
		Behaviour: BehaviourSettings{Scenarios: scenarioModes(map[string]string{"login_bruteforce": sc.LoginBruteforce.Mode, "credential_stuffing": sc.CredentialStuffing.Mode,
			"path_probing": sc.PathProbing.Mode, "aggressive_crawl": sc.AggressiveCrawl.Mode, "waf_repeat": sc.WAFRepeat.Mode}), ScenariosRecommended: maps.Clone(config.ScenarioRecommended),
			RateLimits: len(c.Behaviour.RateLimits)},
		Monitoring:       MonitorSettings{Enabled: c.Monitoring.On(), Host: c.Monitoring.HostOn(), Keep: c.Monitoring.Keep},
		AllowlistEntries: len(allow),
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
