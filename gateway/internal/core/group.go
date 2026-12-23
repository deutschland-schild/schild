package core

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// What the gateway and the group of gateways (ADR-0010) do for each other.

// Group is the group of this gateway, nil without cluster.enabled and before the
// modules are made. It is the same through every reload.
func (gw *Gateway) Group() group.Group {
	if gw.modules.Load() == nil {
		return nil
	}
	return group.Of(gw.core())
}

// startGroup comes before the other services: they find its records.
func (gw *Gateway) startGroup() {
	g := gw.Group()
	if g == nil {
		return
	}
	gw.Gate.InService = func() bool { return gw.Group().InService() }
	gw.Gate.Leaving = gw.Draining
	g.Start()
}

// forGroup is TEMPORARY, see group.Gateway.
func (gw *Gateway) forGroup() group.Gateway {
	return group.Gateway{
		Running:    func() []modules.SchildService { return gw.modules.Load().running },
		Shares:     coreShares{gw},
		Retired:    retiredSettings,
		RetryRules: gw.retrySharedRules,
		Ready:      gw.Gate.Ready,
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
		gw.Gate.Exceptions.Load(xs)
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
	return caddymodule.DefaultStorage(gw.dataDir)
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
	gw.ingress.stop()
	cfg, g := gw.Config(), gw.Group()
	if g == nil || gw.opts.NoListeners {
		return
	}
	g.Leave()
	d := cfg.Cluster.Drain.Delay()
	if d <= 0 {
		return
	}
	gw.log.Info("cluster: this node left traffic (readiness 503), it stops when the balancer had time to see it", "delay", d.String(), "grace", cfg.Cluster.Drain.Grace().String())
	time.Sleep(d)
}

// testGroupHashKey replaces the hash key of the group in tests that run
// nodes of two groups in one process: the keyed hashes of the behaviour
// package are one per process (behaviour_engine.SetHashKey), so a second group
// would break the tables of the first. Nil outside those tests.
var testGroupHashKey *[16]byte

const clusterModule = "schild.cluster"

// CheckClusterModule refuses a schild.yaml that switches the group on without its
// module: a gateway that belongs to a group never runs alone.
func CheckClusterModule(cfg *config.Site, loaded map[string]modules.SchildServiceFactory) error {
	if !cfg.Cluster.Enabled || loaded[clusterModule] != nil {
		return nil
	}
	return errors.New("cluster.enabled is true, and the module " + clusterModule + " is not loaded: " + LoadModule + ", or set cluster.enabled to false")
}

// joinGroup runs before the modules are made: they and the audit log need to know who
// this gateway is in its group.
func (gw *Gateway) joinGroup(cfg *config.Site) error {
	if !cfg.Cluster.Enabled {
		return nil
	}
	if err := CheckClusterModule(cfg, gw.opts.Modules.Factories); err != nil {
		return err
	}
	// From the start: no release on this node goes without its lift for
	// the group (store/outbox.go).
	gw.Store.ShareLifts()
	joiner, ok := gw.opts.Modules.Factories[clusterModule].(group.Joiner)
	if !ok {
		return errors.New("module " + clusterModule + ": it cannot join a group")
	}
	who, err := joiner.Join(cfg, gw.dataDir, gw.log)
	if err != nil {
		return err
	}
	gw.groupNodeID, gw.groupHashKey = who.NodeID, who.HashKey
	if testGroupHashKey != nil && who.HashKey != nil {
		gw.groupHashKey = testGroupHashKey
	}
	return nil
}

// eventNode is the name the events of this gateway carry as their source.
// In a group it is the node's name in the group (cluster.name, with
// cluster.name_from_host its host, else node_name) and ends with the start
// of the node id: the nodes tell their own events from the others' by it,
// and a deployment often gives every node the same node_name.
func (gw *Gateway) eventNode(cfg *config.Site) string {
	if gw.groupNodeID == "" {
		return cfg.NodeName
	}
	host, _ := os.Hostname()
	name := cfg.MemberName(host)
	if len(name) > 48 {
		name = name[:48]
	}
	return name + "." + strings.TrimPrefix(gw.groupNodeID, "n-")[:12]
}
