package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// What the gateway does for the module schild.agentapi.

// forAgentAPI is TEMPORARY, see modules.ForAgentAPI.
func (gw *Gateway) forAgentAPI() modules.ForAgentAPI {
	return modules.ForAgentAPI{
		Mode: func() string { return gw.Config().Mode },
		EvalLimits: func() (int, time.Duration) {
			slots := gw.HotPath().EvaluationSlots()
			return slots.Most, slots.QueueWait
		},
		ConfigVersion: func() string { return *gw.configHash.Load() },
		OwnAddresses:  gw.ownFilter,
		Released:      func(ip netip.Addr) bool { return gw.Released.Running(ip, time.Now()) },

		FlushIncidents: func(ctx context.Context) { gw.HotPath().FlushIncidents(ctx) },
		Exceptions:     modules.AgentExceptions{List: gw.listRuleExceptions, Create: gw.createRuleException, Remove: gw.removeRuleException},
	}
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
	res := gw.resolver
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
		if list.Overlaps(key, now) || (res != nil && res.TrustedOverlaps(key)) {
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
	gw.loaded.Store(&loadedConfig{schildYAML: raw, localRules: localRules})
}

// loadedConfig are schild.yaml and the rules of rules.d.
type loadedConfig struct {
	schildYAML []byte
	localRules string
}
