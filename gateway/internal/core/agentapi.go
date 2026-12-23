package core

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

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What the gateway does for the module schild.agentapi.

// forAgentAPI is TEMPORARY, see modules.ForAgentAPI.
func (gw *Gateway) forAgentAPI() modules.ForAgentAPI {
	return modules.ForAgentAPI{
		Mode: func() string { return gw.Gate.Settings().Mode },
		EvalLimits: func() (int, time.Duration) {
			lim := gw.Gate.EvalLimits()
			return lim.MaxConcurrent, lim.QueueWait
		},
		ConfigVersion: func() string { return *gw.configHash.Load() },
		OwnAddresses:  gw.ownFilter,
		Released:      func(ip netip.Addr) bool { return gw.Gate.Exceptions.Running(ip, time.Now()) },

		FlushIncidents: gw.Gate.FlushIncidents,
		Exceptions:     modules.AgentExceptions{List: gw.listRuleExceptions, Create: gw.createRuleException, Remove: gw.removeRuleException},
	}
}

// The switch of the agent API in schild.db, as feature/agentapi stores it. The core
// knows it by name: a build without the module must not start as if the API were there
// that somebody switched on.
const (
	agentSwitchKey = "agent_api_v1"
	agentModule    = "schild.agentapi"
)

// checkAgentModule refuses to start a gateway without the module while the dashboard has
// the agent API switched on. Without that switch a config that leaves the module out
// leaves the API out: its settings lie with the module, so nothing else can say "off".
func (gw *Gateway) checkAgentModule(ctx context.Context, from map[string]modules.SchildServiceFactory) error {
	if from[agentModule] != nil {
		return nil
	}
	raw, err := gw.Store.Get(ctx, agentSwitchKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	var set struct {
		Enabled bool `json:"enabled"` // false in a part of the switch, which a group shares field by field
	}
	if err == nil {
		err = json.Unmarshal(raw, &set)
	}
	if err != nil {
		return fmt.Errorf("the switch of the agent API: %w", err)
	}
	if !set.Enabled {
		return nil
	}
	return fmt.Errorf("the dashboard switched the agent API on, and the module %s is not loaded: "+LoadModule+", or switch it off in the dashboard with a build that has the module", agentModule)
}

// ownAddress: nobody blocks the allowlist, this host or a trusted
// proxy: blocking a proxy would block everyone behind it (FEAT-13).
func (gw *Gateway) ownAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	return gw.ownFilter()(netip.PrefixFrom(ip, ip.BitLen()))
}

// ownFilter returns the test of ownAddress for client keys: true when the key
// shares an address with the allowlist, a trusted proxy or this host. A key
// is an IPv4 address or an IPv6 /64, and one own address inside the /64 is
// enough. The addresses of this host are read once per filter, so a caller
// with many keys (the blocks for the firewall, every second while a firewall
// waits) builds one filter and asks it for each.
func (gw *Gateway) ownFilter() func(netip.Prefix) bool {
	now := time.Now()
	res := gw.Gate.Settings().Resolver
	var host []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, x := range addrs {
			if p, err := netip.ParsePrefix(x.String()); err == nil {
				host = append(host, p.Addr().Unmap())
			}
		}
	}
	list := gw.modules.Load().allowlist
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

// setConfigHash sets the config version of the agent API: schild.yaml and rules.d
// as loaded.
func (gw *Gateway) setConfigHash(localRules string) {
	raw, _ := os.ReadFile(gw.opts.ConfigPath)
	h := sha256.New()
	h.Write(raw)
	h.Write([]byte{0})
	h.Write([]byte(localRules))
	hash := hex.EncodeToString(h.Sum(nil))
	gw.configHash.Store(&hash)
	if g := gw.Group(); g != nil {
		g.SetConfig(raw, localRules)
	}
}
