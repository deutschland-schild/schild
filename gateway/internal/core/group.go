package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// What the gateway and the group of gateways (ADR-0010) do for each other.

// forCluster is TEMPORARY, see modules.ForCluster.
func (gw *Gateway) forCluster() modules.ForCluster {
	return modules.ForCluster{
		SharedValues: gw.sharedValues,
		SharedTables: gw.sharedTables,
		Retired:      retiredSettings,
		LoadedConfig: func() ([]byte, string) {
			loaded := gw.loaded.Load()
			return loaded.schildYAML, loaded.localRules
		}}
}

// caddyStorage is SchildCore.CaddyStorage: the one of the Caddyfile, or that below the data
// directory.
func (gw *Gateway) caddyStorage() string {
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
