package app

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/management/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/management/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/management/integrationapi"
)

// The management packages (dashboard, agentapi, integrationapi) name what
// they read through consumer-side interfaces and DTOs of their own; the
// adapters in this file convert the gateway's feature types (behaviour,
// allowlist, accesslock, humancheck) at the boundary. This keeps
// internal/management/* free of imports from internal/feature/*.

// ---------------------------------------------------------------- allowlist

// dashboardAllowAPI wraps the gateway's allowlist for the dashboard.
type dashboardAllowAPI struct{ l *allowlist.List }

func (w dashboardAllowAPI) Match(ip netip.Addr, now time.Time) (string, *dashboard.AllowEntry) {
	level, e := w.l.Match(ip, now)
	if e == nil {
		return level, nil
	}
	return level, dashboardAllowEntry(e)
}

func (w dashboardAllowAPI) Entries() []*dashboard.AllowEntry {
	in := w.l.Entries()
	out := make([]*dashboard.AllowEntry, 0, len(in))
	for _, e := range in {
		out = append(out, dashboardAllowEntry(e))
	}
	return out
}

func dashboardAllowEntry(e *allowlist.Entry) *dashboard.AllowEntry {
	return &dashboard.AllowEntry{AllowEntry: e.AllowEntry, Resolved: e.Resolved, Until: e.Until}
}

func dashboardAllowValidate(in dashboard.AllowInput, now time.Time) (*store.AllowEntry, map[string]string) {
	return allowlist.Validate(allowlist.Input{IP: in.IP, CIDR: in.CIDR, Host: in.Host, Label: in.Label, Level: in.Level, TTL: in.TTL}, now)
}

func dashboardAllowExpiry(ttl string, now time.Time) (string, error) {
	return allowlist.Expiry(ttl, now)
}

// ---------------------------------------------------------------- behaviour

// dashboardBehaviour wraps the behaviour engine for the dashboard.
type dashboardBehaviour struct{ e *behaviour.Engine }

func behaviourBlockInfo(b behaviour.BlockInfo) dashboard.BehaviourBlockInfo {
	return dashboard.BehaviourBlockInfo{Scenario: b.Scenario, Since: b.Since, Until: b.Until, Level: b.Level, Incident: b.Incident,
		EventID: b.EventID, NetClass: b.NetClass, Duration: b.Duration, Persisted: b.Persisted, Taken: b.Taken}
}

func (w dashboardBehaviour) ActiveBlock(ip netip.Addr) (dashboard.BehaviourBlockInfo, bool) {
	bi, ok := w.e.ActiveBlock(ip)
	return behaviourBlockInfo(bi), ok
}

func (w dashboardBehaviour) SetAgentBlock(a dashboard.BehaviourAgentBlock) (dashboard.BehaviourBlockInfo, bool) {
	bi, ok := w.e.SetAgentBlock(behaviour.AgentBlock{IP: a.IP, TokenID: a.TokenID, Source: a.Source, NetClass: a.NetClass,
		Duration: a.Duration, Incident: a.Incident, EventID: a.EventID, Time: a.Time})
	return behaviourBlockInfo(bi), ok
}

func (w dashboardBehaviour) NewIncident() string               { return w.e.NewIncident() }
func (w dashboardBehaviour) LiftIncident(incident string) bool { return w.e.LiftIncident(incident) }
func (w dashboardBehaviour) IncidentRunning(incident string) bool {
	return w.e.IncidentRunning(incident)
}
func (w dashboardBehaviour) IncidentKey(incident string) (dashboard.BehaviourKey, bool) {
	return w.e.IncidentKey(incident)
}
func (w dashboardBehaviour) ReleasedSince(ip netip.Addr, t time.Time) bool {
	return w.e.ReleasedSince(ip, t)
}
func (w dashboardBehaviour) ReleaseIncidents(ip netip.Addr) (int, []string) {
	return w.e.ReleaseIncidents(ip)
}
func (w dashboardBehaviour) Forget(ip netip.Addr) int { return w.e.Forget(ip) }

func (w dashboardBehaviour) RunningBlocks() []dashboard.BehaviourRunningBlock {
	in := w.e.RunningBlocks()
	out := make([]dashboard.BehaviourRunningBlock, 0, len(in))
	for _, b := range in {
		out = append(out, dashboard.BehaviourRunningBlock{Key: b.Key, BehaviourBlockInfo: behaviourBlockInfo(b.BlockInfo)})
	}
	return out
}

func (w dashboardBehaviour) Limits() []*dashboard.BehaviourLimit {
	in := w.e.Limits()
	out := make([]*dashboard.BehaviourLimit, 0, len(in))
	for _, l := range in {
		out = append(out, &dashboard.BehaviourLimit{RateLimit: l.RateLimit, Source: l.Source, Preset: l.Preset, Recommended: l.Recommended})
	}
	return out
}

func (w dashboardBehaviour) LimitMatched24h(id string) int { return w.e.LimitMatched24h(id) }
func (w dashboardBehaviour) LimitCounts24h(id string) (int, int) {
	return w.e.LimitCounts24h(id)
}
func (w dashboardBehaviour) LearnUntil() time.Time                  { return w.e.LearnUntil() }
func (w dashboardBehaviour) Mode(id string) string                  { return w.e.Mode(id) }
func (w dashboardBehaviour) EffectiveMode(id string) string         { return w.e.EffectiveMode(id) }
func (w dashboardBehaviour) Thresholds(id string) config.Thresholds { return w.e.Thresholds(id) }
func (w dashboardBehaviour) Counts24h(scenario string) (int, int)   { return w.e.Counts24h(scenario) }
func (w dashboardBehaviour) ActiveBlocks() map[string]int           { return w.e.ActiveBlocks() }

func behaviourWave(w behaviour.Wave) dashboard.BehaviourWave {
	return dashboard.BehaviourWave{ID: w.ID, Detector: w.Detector, Host: w.Host, Route: w.Route, Response: w.Response,
		Mode: w.Mode, Action: w.Action, Reason: w.Reason, Started: w.Started, Until: w.Until, Ended: w.Ended,
		EndReason: w.EndReason, Senders: w.Senders, Count: w.Count, Threshold: w.Threshold, WindowS: w.WindowS,
		Baseline: w.Baseline, Fingerprint: w.Fingerprint, FPKind: w.FPKind, UserAgents: w.UserAgents,
		RequestSig: w.RequestSig, WAFRules: w.WAFRules, Stopped: w.Stopped, Incident: w.Incident}
}

func (w dashboardBehaviour) WaveByID(id string) (dashboard.BehaviourWave, bool) {
	wave, ok := w.e.WaveByID(id)
	return behaviourWave(wave), ok
}

func (w dashboardBehaviour) EndWave(id string) (dashboard.BehaviourWave, bool, bool) {
	wave, ok, active := w.e.EndWave(id)
	return behaviourWave(wave), ok, active
}

func (w dashboardBehaviour) DistributedMode(id string) (string, string) {
	return w.e.DistributedMode(id)
}
func (w dashboardBehaviour) DistributedThresholds(id string) config.DetectorThresholds {
	return w.e.DistributedThresholds(id)
}
func (w dashboardBehaviour) Waves24h(detector string) int { return w.e.Waves24h(detector) }

// compiledLimit wraps behaviour.CompileLimit for the dashboard dry run.
type compiledLimit struct{ l *behaviour.Limit }

func (c compiledLimit) DryRun(reqs func(yield func(t time.Time, ip netip.Addr, method, host, path string) bool)) (int, int, int) {
	return c.l.DryRun(reqs)
}

func dashboardCompileLimit(r config.RateLimit) (dashboard.CompiledLimit, error) {
	l, err := behaviour.CompileLimit(r)
	if err != nil {
		return nil, err
	}
	return compiledLimit{l: l}, nil
}

func dashboardBehaviourDefaults() dashboard.BehaviourDefaults {
	return dashboard.BehaviourDefaults{Scenarios: behaviour.Defaults, Distributed: behaviour.DistributedDefaults}
}

// agentapiBlockEngine wraps the behaviour engine for the agent API's block
// writes.
type agentapiBlockEngine struct{ e *behaviour.Engine }

func (w agentapiBlockEngine) AgentBlocks() int { return w.e.AgentBlocks() }

func (w agentapiBlockEngine) ActiveBlock(ip netip.Addr) (agentapi.BlockInfo, bool) {
	bi, ok := w.e.ActiveBlock(ip)
	return agentapiBlockInfo(bi), ok
}

func (w agentapiBlockEngine) RunningBlocks() []agentapi.RunningBlock {
	in := w.e.RunningBlocks()
	out := make([]agentapi.RunningBlock, 0, len(in))
	for _, b := range in {
		out = append(out, agentapi.RunningBlock{Key: b.Key, BlockInfo: agentapiBlockInfo(b.BlockInfo)})
	}
	return out
}

func agentapiBlockInfo(bi behaviour.BlockInfo) agentapi.BlockInfo {
	return agentapi.BlockInfo{Scenario: bi.Scenario, Since: bi.Since, Until: bi.Until, Level: bi.Level, Incident: bi.Incident,
		EventID: bi.EventID, NetClass: bi.NetClass, Duration: bi.Duration, Persisted: bi.Persisted, Taken: bi.Taken}
}

func (w agentapiBlockEngine) NewIncident() string { return w.e.NewIncident() }

func (w agentapiBlockEngine) SetAgentBlock(a agentapi.AgentBlock) (agentapi.BlockInfo, bool) {
	bi, ok := w.e.SetAgentBlock(behaviour.AgentBlock{IP: a.IP, TokenID: a.TokenID, Source: a.Source, NetClass: a.NetClass,
		Duration: a.Duration, Incident: a.Incident, EventID: a.EventID, Time: a.Time})
	return agentapi.BlockInfo{Scenario: bi.Scenario, Since: bi.Since, Until: bi.Until, Level: bi.Level, Incident: bi.Incident,
		EventID: bi.EventID, NetClass: bi.NetClass, Duration: bi.Duration, Persisted: bi.Persisted, Taken: bi.Taken}, ok
}

func (w agentapiBlockEngine) IncidentRunning(incident string) bool {
	return w.e.IncidentRunning(incident)
}
func (w agentapiBlockEngine) LiftIncident(incident string) bool { return w.e.LiftIncident(incident) }

// ---------------------------------------------------------------- access

// dashboardAccess converts the gateway's access lock entries for the
// dashboard API.
func dashboardAccessEntry(e *accesslock.Entry) *dashboard.AccessEntry {
	if e == nil {
		return nil
	}
	return &dashboard.AccessEntry{Protection: e.Protection, UpdatedAt: e.UpdatedAt, Actor: e.Actor}
}

func dashboardAccessMaintenance(m *accesslock.Maintenance) *dashboard.AccessMaintenance {
	if m == nil {
		return nil
	}
	return &dashboard.AccessMaintenance{Message: m.Message, UpdatedAt: m.UpdatedAt, Actor: m.Actor}
}

func integrationAccessEntry(e *accesslock.Entry) *integrationapi.AccessEntry {
	if e == nil {
		return nil
	}
	return &integrationapi.AccessEntry{Protection: e.Protection, UpdatedAt: e.UpdatedAt, Actor: e.Actor}
}

func integrationAccessMaintenance(m *accesslock.Maintenance) *integrationapi.AccessMaintenance {
	if m == nil {
		return nil
	}
	return &integrationapi.AccessMaintenance{Message: m.Message, UpdatedAt: m.UpdatedAt, Actor: m.Actor}
}

// ---------------------------------------------------------------- human check

func dashboardHumanCheckEntry(e *humancheck.Entry) *dashboard.HumanCheckEntry {
	if e == nil {
		return nil
	}
	return &dashboard.HumanCheckEntry{Policy: e.Policy, UpdatedAt: e.UpdatedAt, Actor: e.Actor, User: e.User}
}

func dashboardHumanCheckCounters(c humancheck.Counters) dashboard.HumanCheckCounters {
	return dashboard.HumanCheckCounters{Served: c.Served, Passed: c.Passed, NoJS: c.NoJS, Invalid: c.Invalid}
}

// ---------------------------------------------------------------- blocks (portal)

func integrationWebsiteBlock(b behaviour.WebsiteBlock) integrationapi.WebsiteBlock {
	return integrationapi.WebsiteBlock{ID: b.ID, Website: b.Website, IP: b.IP, CIDR: b.CIDR, Reason: b.Reason,
		Since: b.Since, Until: b.Until, SetBy: b.SetBy, TokenID: b.TokenID, TokenLabel: b.TokenLabel, Actor: b.Actor}
}

func integrationWebsiteBlocks(in []behaviour.WebsiteBlock) []integrationapi.WebsiteBlock {
	out := make([]integrationapi.WebsiteBlock, 0, len(in))
	for _, b := range in {
		out = append(out, integrationWebsiteBlock(b))
	}
	return out
}
