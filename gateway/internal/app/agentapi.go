package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What the app does for the module schild.agentapi.

// forAgentAPI is TEMPORARY, see modules.ForAgentAPI.
func (a *App) forAgentAPI() modules.ForAgentAPI {
	return modules.ForAgentAPI{
		Mode: func() string { return a.Gate.Settings().Mode },
		EvalLimits: func() (int, time.Duration) {
			lim := a.Gate.EvalLimits()
			return lim.MaxConcurrent, lim.QueueWait
		},
		ConfigVersion: func() string { return *a.configHash.Load() },
		OwnAddresses:  a.ownFilter,
		Released:      func(ip netip.Addr) bool { return a.Gate.Exceptions.Running(ip, time.Now()) },

		FlushIncidents: a.Gate.FlushIncidents,
		Exceptions:     modules.AgentExceptions{List: a.listRuleExceptions, Create: a.createRuleException, Remove: a.removeRuleException},
		Pages: modules.AgentPages{Websites: a.Dashboard.WebsiteList, Website: a.Dashboard.WebsiteDetail, SitesAffected: a.Dashboard.SitesAffected,
			IncidentBlock: a.agentIncidentBlock,
			Overview:      func(ctx context.Context) any { return a.Dashboard.Overview(ctx) },
			FalsePositives: func(ctx context.Context, site string, from, to time.Time) (any, error) {
				return a.Dashboard.FalsePositiveHints(ctx, site, from, to)
			}},
	}
}

// The switch of the agent API in schild.db, as feature/agentapi stores it. The
// core knows it by name, because the agent API is on unless somebody turns it
// off: a build without the module must not start as if it were there.
const (
	agentSwitchKey = "agent_api_v1"
	agentModule    = "schild.agentapi"
)

// checkAgentModule refuses to start a gateway whose agent API is on, by
// schild.yaml and by the switch of the dashboard, and that has no module for it.
func (a *App) checkAgentModule(ctx context.Context, cfg *config.Site, from map[string]modules.SchildServiceFactory) error {
	if from[agentModule] != nil || !cfg.AgentAPI.On() {
		return nil
	}
	var set struct {
		Enabled *bool `json:"enabled"`
	}
	raw, err := a.Store.Get(ctx, agentSwitchKey)
	if err == nil {
		err = json.Unmarshal(raw, &set)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("the switch of the agent API: %w", err)
	}
	where := "agent_api.enabled is true"
	if set.Enabled != nil {
		if !*set.Enabled {
			return nil
		}
		where += ", and the dashboard switched the agent API on"
	}
	return fmt.Errorf("%s, and the module %s is not loaded: "+LoadModule+", or set agent_api.enabled to false", where, agentModule)
}

// ownAddress: nobody blocks the allowlist, this host or a trusted
// proxy: blocking a proxy would block everyone behind it (FEAT-13).
func (a *App) ownAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	return a.ownFilter()(netip.PrefixFrom(ip, ip.BitLen()))
}

// ownFilter returns the test of ownAddress for client keys: true when the key
// shares an address with the allowlist, a trusted proxy or this host. A key
// is an IPv4 address or an IPv6 /64, and one own address inside the /64 is
// enough. The addresses of this host are read once per filter, so a caller
// with many keys (the blocks for the firewall, every second while a firewall
// waits) builds one filter and asks it for each.
func (a *App) ownFilter() func(netip.Prefix) bool {
	now := time.Now()
	res := a.Gate.Settings().Resolver
	var host []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, x := range addrs {
			if p, err := netip.ParsePrefix(x.String()); err == nil {
				host = append(host, p.Addr().Unmap())
			}
		}
	}
	list := a.allowlist()
	return func(key netip.Prefix) bool {
		if (list != nil && list.Overlaps(key, now)) || (res != nil && res.TrustedOverlaps(key)) {
			return true
		}
		for _, h := range host {
			if key.Contains(h) {
				return true
			}
		}
		return false
	}
}

// agentIncidentBlock is the block behind an incident for the agent API.
func (a *App) agentIncidentBlock(ctx context.Context, in *store.Incident) *contractapi.IncidentBlock {
	b := a.Dashboard.IncidentBlock(ctx, in)
	if b == nil {
		return nil
	}
	out := &contractapi.IncidentBlock{Source: b.Source, Until: b.Until, Level: b.Level, NetClass: b.NetClass, DurationS: b.DurationS, Persisted: b.Persisted,
		EndedAt: b.EndedAt, Incident: b.Incident, AgentReason: b.AgentReason}
	if b.SetBy != nil {
		out.SetBy = &contractapi.BlockSetBy{TokenID: b.SetBy.TokenID, TokenLabel: b.SetBy.TokenLabel}
	}
	return out
}

// setConfigHash sets the config version of the agent API: schild.yaml and rules.d
// as loaded.
func (a *App) setConfigHash(localRules string) {
	raw, _ := os.ReadFile(a.opts.ConfigPath)
	h := sha256.New()
	h.Write(raw)
	h.Write([]byte{0})
	h.Write([]byte(localRules))
	hash := hex.EncodeToString(h.Sum(nil))
	a.configHash.Store(&hash)
	group := groupConfigVersion(raw, localRules)
	a.groupConfig.Store(&group)
}
