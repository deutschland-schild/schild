package core

import (
	"context"
	"net/netip"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// What the gateway and the group of gateways (ADR-0010) do for each other.

// forCluster is TEMPORARY, see modules.ForCluster.
func (gw *Gateway) forCluster() modules.ForCluster {
	return modules.ForCluster{
		SharedValues: gw.sharedValues,
		SharedTables: gw.sharedTables,
		Retired:      retiredSettings,
		RetryRules:   gw.retrySharedRules,
		Ready:        func() bool { return gw.HotPath().Ready() },
		Erase:        gw.eraseForGroup,
		InstalledAt: func(ctx context.Context) string {
			at, _ := gw.Store.Get(ctx, installedAtKey)
			return string(at)
		},
		StorageRoot: gw.storageRoot,
		LoadedConfig: func() ([]byte, string) {
			loaded := gw.loaded.Load()
			return loaded.schildYAML, loaded.localRules
		},
		EndProcess:  gw.Drain,
		NameGateway: gw.nameGateway}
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

// Drain takes this gateway out of traffic and stops it, like SIGTERM.
func (gw *Gateway) Drain() { gw.drainOnce.Do(func() { close(gw.drainCh) }) }

// DrainRequested is closed by Drain: the process is to stop.
func (gw *Gateway) DrainRequested() <-chan struct{} { return gw.drainCh }

// DrainTraffic is the first part of the end of the process: a module may first have a
// balancer send new connections elsewhere (cluster). Then the stop goes on; Caddy ends idle
// connections and lets running requests finish. From here on no Caddyfile is loaded any more.
func (gw *Gateway) DrainTraffic() {
	gw.leaving.Store(true)
	gw.ingress.Stop()
	if gw.opts.NoListeners {
		return
	}
	for _, m := range gw.modules.Load().leavesTraffic {
		m.LeaveTraffic()
	}
}

// nameGateway is modules.ForCluster.NameGateway.
func (gw *Gateway) nameGateway(name string) {
	gw.Events.UseNode(name)
	gw.Audit.UseNode(name)
}
