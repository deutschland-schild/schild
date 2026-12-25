//go:build !release

package apptest

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	accesslock "github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl"
	agentapi "github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
	behaviour_impl "github.com/deutschland-schild/schild/gateway/internal/feature/behaviour/impl"
	blocked_addresses "github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses/impl"
	crawlers_contract "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	crawlers "github.com/deutschland-schild/schild/gateway/internal/feature/crawlers/impl"
	dynamic_routes "github.com/deutschland-schild/schild/gateway/internal/feature/dynamic_routes/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/events"
	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
	monitoring_impl "github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/impl/request_ring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
	wafimpl "github.com/deutschland-schild/schild/gateway/internal/feature/waf/impl"
)

// BehaviourOf is the module schild.behaviour of gw.
func BehaviourOf(gw *core.Gateway) *behaviour_impl.BehaviourService {
	return ModuleOf[*behaviour_impl.BehaviourService](gw)
}

// BlockedAddressesOf is the module schild.blocked_addresses of gw.
func BlockedAddressesOf(gw *core.Gateway) *blocked_addresses.BlockedAddressesService {
	return ModuleOf[*blocked_addresses.BlockedAddressesService](gw)
}

// DynamicRoutesOf is the module schild.dynamic_routes of gw.
func DynamicRoutesOf(gw *core.Gateway) *dynamic_routes.DynamicRoutesService {
	return ModuleOf[*dynamic_routes.DynamicRoutesService](gw)
}

// EventLogOf is the event log of gw.
func EventLogOf(gw *core.Gateway) events.EventLog { return ModuleOf[events.EventLog](gw) }

// MonitorOf is NumbersOf with everything the monitoring counts.
func MonitorOf(gw *core.Gateway) *monitoring_impl.Monitor {
	return NumbersOf(gw).(*monitoring_impl.Monitor)
}

// RingOf is RequestsOf with everything the monitoring keeps.
func RingOf(gw *core.Gateway) *request_ring.RequestRing {
	return RequestsOf(gw).(*request_ring.RequestRing)
}

// ConfigHashOf is the config version the agent API shows.
func ConfigHashOf(gw *core.Gateway) string {
	local := ""
	if rules, ok := moduleOf[waf.Rules](gw); ok {
		local = rules.LocalRulesText()
	}
	return agentapi.ConfigVersion(gw.Core().SettingsJSON(), local)
}

// SettingsDropped: settings stored by the dashboard were not applied at the start, and have
// not been saved again since.
func SettingsDropped(gw *core.Gateway) bool {
	rules, ok := moduleOf[waf.Rules](gw)
	return ModuleOf[storage.Storage](gw).RetentionNotApplied() || ok && rules.SettingsDropped()
}

// SentCaddyfilePath is where an older version kept the Caddyfile.
func SentCaddyfilePath(dataDir string) string {
	return filepath.Join(dataDir, "ingress", "sent.caddyfile")
}

// SetTestBlockRuns sets what runs right after a block of a record started on
// a node, and returns how to take it back.
func SetTestBlockRuns(f func(gw *core.Gateway, incident decisions.Incident)) (undo func()) {
	g := func(c modules.SchildCore, incident decisions.Incident) { f(core.GatewayOf(c), incident) }
	behaviour_impl.TestBlockRuns.Store(&g)
	return func() { behaviour_impl.TestBlockRuns.Store(nil) }
}

// SetTestLiftWrite makes f run before a node writes a lift to its group; an
// error of f is the error of the write.
func SetTestLiftWrite(f func(gw *core.Gateway, incident decisions.Incident) error) (undo func()) {
	g := func(c modules.SchildCore, incident decisions.Incident) error { return f(core.GatewayOf(c), incident) }
	behaviour_impl.TestLiftWrite.Store(&g)
	return func() { behaviour_impl.TestLiftWrite.Store(nil) }
}

// SetTestClientBlocks makes f run while a node releases or erases an
// address, after it read the blocks of the client and before it acts.
func SetTestClientBlocks(f func(gw *core.Gateway, done bool)) (undo func()) {
	g := func(c modules.SchildCore, done bool) { f(core.GatewayOf(c), done) }
	behaviour_impl.TestClientBlocks.Store(&g)
	return func() { behaviour_impl.TestClientBlocks.Store(nil) }
}

// HumanCheckOf is the browser check of a gateway.
func HumanCheckOf(t testing.TB, gw *core.Gateway) *humancheck.HumanCheckService {
	t.Helper()
	return ModuleOf[*humancheck.HumanCheckService](gw)
}

// AccessLockOf are the access locks of a gateway.
func AccessLockOf(t testing.TB, gw *core.Gateway) *accesslock.AccessLockService {
	t.Helper()
	return ModuleOf[*accesslock.AccessLockService](gw)
}

const UaGPTBot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"

// CrawlersOf is the crawler control of a gateway.
func CrawlersOf(t testing.TB, gw *core.Gateway) *crawlers.CrawlersService {
	t.Helper()
	return ModuleOf[*crawlers.CrawlersService](gw)
}

func BlockTraining(t *testing.T, s *crawlers.CrawlersService, website string) {
	t.Helper()
	if _, err := s.SetPolicy(t.Context(), website, cc.Input{Categories: map[string]string{"ai_training": cc.Block}}.Next, crawlers_contract.PolicyChange{Actor: author.Dashboard}); err != nil {
		t.Fatal(err)
	}
}

// SetHumanCheckKeysLook changes how often the age of the browser check's
// keys is looked at, and returns how to undo it. A non-positive duration
// pauses the periodic check until restored or changed to a positive value.
func SetHumanCheckKeysLook(d time.Duration) (undo func()) {
	v := int64(d)
	if d <= 0 {
		v = -1
	}
	old := humancheck.KeysLookNS.Swap(v)
	return func() { humancheck.KeysLookNS.Store(old) }
}

// SharedRuleRetry reports whether the last activation failed and optionally
// advances only this node's retry deadline.
func SharedRuleRetry(gw *core.Gateway, advance bool) (pending bool) {
	m, ok := moduleOf[*wafimpl.WAFService](gw)
	return ok && m.RulesOfGroup().RetryPending(advance)
}
