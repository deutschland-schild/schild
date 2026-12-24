package core

import (
	"context"
	"net/netip"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// What the gateway and the group of gateways (ADR-0010) do for each other.

// Group is the group of this gateway, nil without cluster.enabled and before the
// modules are made. It is the same through every reload.
func (gw *Gateway) Group() group.Group {
	set := gw.modules.Load()
	if set == nil {
		return nil
	}
	return set.group.Group()
}

// forGroup is TEMPORARY, see group.Gateway.
func (gw *Gateway) forGroup() group.Gateway {
	return group.Gateway{
		Shares:     coreShares{gw},
		Retired:    retiredSettings,
		RetryRules: gw.retrySharedRules,
		Ready:      func() bool { return gw.HotPath().Ready() },
		Erase:      gw.eraseForGroup,
		InstalledAt: func(ctx context.Context) string {
			at, _ := gw.Store.Get(ctx, installedAtKey)
			return string(at)
		},
		StorageRoot: gw.storageRoot}
}

// eraseForGroup erases an address another node erased, as the dashboard does on
// its own node: events, incidents, sessions, allowlist entries, exceptions and the
// requests of the address.
func (gw *Gateway) eraseForGroup(ctx context.Context, ip netip.Addr, e *contract.Erasure) {
	if _, err := gw.Store.DeleteIP(ctx, e.IP, e.KeepIncidents, store.TruncateBody); err != nil {
		gw.log.Error("cluster: an address erased on another node was not erased here", "from", e.Node, "err", err)
		return
	}
	if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		gw.Released.Load(xs)
	}
	gw.reloadAllowlist(ctx)
	if gw.Requests != nil {
		if _, err := gw.Requests.ForgetIP(ctx, ip); err != nil {
			gw.log.Error("cluster: requests of an address erased on another node were not erased here", "from", e.Node, "err", err)
		}
	}
	gw.log.Debug("cluster: erased an address that was erased on a node of the group", "from", e.Node)
}

// storageRoot is the Caddy storage root of this gateway, as the ingress
// uses it.
func (gw *Gateway) storageRoot() string {
	if ing, _ := gw.PrepareIngress(); ing != nil && ing.StorageRoot != "" {
		return ing.StorageRoot
	}
	return caddy_config.DefaultStorage(gw.dataDir)
}

// Drain takes this node out of traffic and stops it, like SIGTERM.
func (gw *Gateway) Drain() { gw.drainOnce.Do(func() { close(gw.drainCh) }) }

// DrainRequested is closed by Drain: the process is to stop.
func (gw *Gateway) DrainRequested() <-chan struct{} { return gw.drainCh }

// Draining reports whether this gateway left the traffic of its group.
func (gw *Gateway) Draining() bool {
	g := gw.Group()
	return g != nil && g.Leaving()
}

// DrainTraffic is the first part of a stop in a group: the readiness answer
// turns to 503 and the node serves on for cluster.drain.delay_s, so the
// balancer sees it and sends new connections elsewhere before a single one
// is refused. Then the stop goes on; Caddy ends idle connections and lets
// running requests finish within cluster.drain.grace_s. From here on no
// Caddyfile is loaded any more, in a group or not.
func (gw *Gateway) DrainTraffic() {
	gw.ingress.Stop()
	g := gw.Group()
	if g == nil || gw.opts.NoListeners {
		return
	}
	g.Leave()
	d := gw.membership.DrainDelay
	if d <= 0 {
		return
	}
	gw.log.Info("cluster: this node left traffic (readiness 503), it stops when the balancer had time to see it", "delay", d.String(), "grace", gw.membership.DrainGrace.String())
	time.Sleep(d)
}

// joinerOf is the module of the group in the modules of a config, nil without it.
func joinerOf(loaded map[string]modules.SchildServiceFactory) group.Joiner {
	joiner, _ := loaded["schild.cluster"].(group.Joiner)
	return joiner
}

// membershipOf is nil for a gateway that runs alone, also in a build without the module.
func membershipOf(loaded map[string]modules.SchildServiceFactory) *group.Membership {
	if joiner := joinerOf(loaded); joiner != nil {
		return joiner.Membership()
	}
	return nil
}

// checkSameGroup refuses a reload that changes the settings of the group.
func (gw *Gateway) checkSameGroup(loaded map[string]modules.SchildServiceFactory) error {
	next := joinerOf(loaded)
	if next == nil {
		return nil // a build without the module
	}
	if keys := next.StartOnlyChanges(joinerOf(gw.opts.Modules.Factories)); len(keys) > 0 {
		return &StartOnlyError{Keys: keys}
	}
	return nil
}

// nameGateway is modules.ForCluster.NameGateway.
func (gw *Gateway) nameGateway(name string) {
	gw.Events.UseNode(name)
	gw.Audit.UseNode(name)
}
