package app

import (
	"context"
	"errors"
	"fmt"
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
	clusterimpl "github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster/impl/mesh"
)

// What the app and the group of gateways (ADR-0010) do for each other.

// Group is the group of this gateway, nil without cluster.enabled.
func (a *App) Group() group.Group {
	if a.clusterState == nil { // a nil pointer is no nil interface
		return nil
	}
	return a.clusterState
}

func (a *App) openCluster(cfg *config.Site) (err error) {
	if cfg.Cluster.Enabled {
		a.clusterState, err = clusterimpl.NewClusterState(a.core())
	}
	return err
}

// startGroup comes before the other services: they find its records.
func (a *App) startGroup() {
	g := a.Group()
	if g == nil {
		return
	}
	a.Gate.InService = func() bool { return a.Group().InService() }
	a.Gate.Leaving = a.Draining
	g.Start()
}

// groupRecords and groupRoutes are modules.SchildCore.GroupRecords and GroupRoutes.
func (a *App) groupRecords() modules.GroupRecords {
	if g := a.Group(); g != nil {
		return g.Records()
	}
	return nil
}

func (a *App) groupRoutes() modules.GroupRoutes {
	if g := a.Group(); g != nil {
		return g.Routes()
	}
	return nil
}

// forCluster is TEMPORARY, see modules.ForCluster.
func (a *App) forCluster() modules.ForCluster {
	return modules.ForCluster{
		Running:    func() []modules.SchildService { return a.modules.Load().running },
		Shares:     coreShares{a},
		Retired:    retiredSettings,
		RetryRules: a.retrySharedRules,
		Ready:      a.Gate.Ready,
		Erase:      a.eraseForGroup,
		InstalledAt: func(ctx context.Context) string {
			at, _ := a.Store.Get(ctx, installedAtKey)
			return string(at)
		},
		StorageRoot: a.storageRoot}
}

// eraseForGroup erases an address another node erased, as the dashboard does on
// its own node: events, incidents, sessions, allowlist entries, exceptions and the
// requests of the address.
func (a *App) eraseForGroup(ctx context.Context, ip netip.Addr, e *contract.Erasure) {
	if _, err := a.Store.DeleteIP(ctx, e.IP, e.KeepIncidents, store.TruncateBody); err != nil {
		a.log.Error("cluster: an address erased on another node was not erased here", "from", e.Node, "err", err)
		return
	}
	if xs, err := a.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		a.Gate.Exceptions.Load(xs)
	}
	a.reloadAllowlist(ctx)
	if a.Requests != nil {
		if _, err := a.Requests.ForgetIP(ctx, ip); err != nil {
			a.log.Error("cluster: requests of an address erased on another node were not erased here", "from", e.Node, "err", err)
		}
	}
	a.log.Debug("cluster: erased an address that was erased on a node of the group", "from", e.Node)
}

// storageRoot is the Caddy storage root of this gateway, as the ingress
// uses it.
func (a *App) storageRoot() string {
	if ing, _ := a.PrepareIngress(); ing != nil && ing.StorageRoot != "" {
		return ing.StorageRoot
	}
	return caddymodule.DefaultStorage(a.dataDir)
}

// Drain takes this node out of traffic and stops it, like SIGTERM.
func (a *App) Drain() { a.drainOnce.Do(func() { close(a.drainCh) }) }

// DrainRequested is closed by Drain: the process is to stop.
func (a *App) DrainRequested() <-chan struct{} { return a.drainCh }

// Draining reports whether this gateway left the traffic of its group.
func (a *App) Draining() bool {
	g := a.Group()
	return g != nil && g.Leaving()
}

// DrainTraffic is the first part of a stop in a group: the readiness answer
// turns to 503 and the node serves on for cluster.drain.delay_s, so the
// balancer sees it and sends new connections elsewhere before a single one
// is refused. Then the stop goes on; Caddy ends idle connections and lets
// running requests finish within cluster.drain.grace_s. From here on no
// Caddyfile is loaded any more, in a group or not.
func (a *App) DrainTraffic() {
	a.ingress.stop()
	cfg, g := a.Config(), a.Group()
	if g == nil || a.opts.NoListeners {
		return
	}
	g.Leave()
	d := cfg.Cluster.Drain.Delay()
	if d <= 0 {
		return
	}
	a.log.Info("cluster: this node left traffic (readiness 503), it stops when the balancer had time to see it", "delay", d.String(), "grace", cfg.Cluster.Drain.Grace().String())
	time.Sleep(d)
}

// testGroupHashKey replaces the hash key of the group in tests that run
// nodes of two groups in one process: the keyed hashes of the behaviour
// package are one per process (behaviour_engine.SetHashKey), so a second group
// would break the tables of the first. Nil outside those tests.
var testGroupHashKey *[16]byte

// prepareCluster runs before the modules are made: a node set up by
// configuration lets itself into its group (cluster.secret_file), and the
// modules get the key of the group for their hashes, so the nodes can
// merge what they count (modules.SchildCore.GroupHashKey). A node that cannot be set
// up stops the start: with cluster.enabled a gateway never runs alone.
func (a *App) prepareCluster(cfg *config.Site) error {
	if !cfg.Cluster.Enabled {
		return nil
	}
	// From the start: no release on this node goes without its lift for
	// the group (store/outbox.go).
	a.Store.ShareLifts()
	dir := clusterimpl.ClusterDir(a.dataDir)
	if cfg.Cluster.SecretFile != "" {
		// The same files were deployed to every node.
		secret, err := mesh.ReadSecret(cfg.Cluster.SecretFile)
		if err != nil {
			return fmt.Errorf("cluster: the node is not set up (%w); deploy the group secret to cluster.secret_file (schild cluster secret makes one), or set cluster.enabled false", err)
		}
		host, _ := os.Hostname()
		_, moved, err := mesh.Configure(dir, cfg.MemberName(host), cfg.Cluster.Address(), secret, nil)
		if moved != nil {
			a.log.Warn("cluster: cluster.secret_file names another group than this node was in: it moved there and took along what it held. The other nodes follow when they start with the same file",
				"from", moved.From, "to", moved.To, "records", moved.Carried, "left", moved.Skipped, "old_directory", moved.Aside)
		}
		switch {
		case errors.Is(err, mesh.ErrRemovedSelf):
			// A removed node serves with the state it has and shares
			// nothing, as it did before its stop (startCluster).
		case err != nil:
			return fmt.Errorf("cluster: the node is not set up from cluster.secret_file (%w); the cluster directory %s stays as it was. Fix the cause, or set cluster.enabled false", err, dir)
		}
	}
	if id, ok := mesh.Identity(dir); ok {
		a.groupNodeID = id
	}
	if key, ok := mesh.HashKey(dir); ok {
		if testGroupHashKey != nil {
			key = *testGroupHashKey
		}
		a.groupHashKey = &key
	}
	return nil
}

// eventNode is the name the events of this gateway carry as their source.
// In a group it is the node's name in the group (cluster.name, with
// cluster.name_from_host its host, else node_name) and ends with the start
// of the node id: the nodes tell their own events from the others' by it,
// and a deployment often gives every node the same node_name.
func (a *App) eventNode(cfg *config.Site) string {
	if a.groupNodeID == "" {
		return cfg.NodeName
	}
	host, _ := os.Hostname()
	name := cfg.MemberName(host)
	if len(name) > 48 {
		name = name[:48]
	}
	return name + "." + strings.TrimPrefix(a.groupNodeID, "n-")[:12]
}
