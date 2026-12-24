package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/keys"
	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/internal/core/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/sites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/metrics"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/lib/body_temp"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

// The phase helpers of New, in the order it calls them. Wiring stays
// explicit (no init()); each phase only fills the fields of Gateway that the
// phases after it read.

// openStore prepares the data directory, opens the store and returns the
// configuration with the stored settings overlay applied. It also records the
// installation time when it is missing.
func (gw *Gateway) openStore(ctx context.Context, cfg *config.Site) (*config.Site, error) {
	if gw.opts.BodyTemp {
		n, err := body_temp.Prepare(gw.dataDir)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			gw.log.Info("removed temp files of request bodies from an earlier process", "files", n)
		}
	}
	var err error
	gw.Store, err = store.OpenMigrate(filepath.Join(gw.dataDir, "schild.db"), gw.log)
	if err != nil {
		return nil, fmt.Errorf("open store in %s: %w", gw.dataDir, err)
	}
	gw.retentionRuntime = retention.LoadRuntimeConfig(ctx, gw.Store, gw.log)
	gw.useRuntimeRetention(cfg)
	if _, err := gw.Store.Get(ctx, installedAtKey); err != nil {
		_ = gw.Store.Put(ctx, installedAtKey, []byte(time.Now().UTC().Format(time.RFC3339)))
	}
	return cfg, nil
}

// prepareServices warns about the effective configuration and opens the
// services every later phase reports to: the cluster node, the
// audit log, the retention, the event log and the website registry.
func (gw *Gateway) prepareServices(ctx context.Context, cfg *config.Site) error {
	if cfg.Profile == "test" {
		gw.log.Warn("TEST PROFILE: nothing is blocked, every source only records what it would block. Never use this outside the test lab or the live test on own projects.")
	}
	gw.Metrics = metrics.NoMetrics.Metrics() // until the modules are made (useMetrics)
	// Before the event log and the engine: both take from the group.
	if err := gw.joinGroup(cfg); err != nil {
		return err
	}
	// After it joined its group: an entry names the node as its events do.
	if err := gw.openAudit(ctx, cfg); err != nil {
		return err
	}
	gw.Retention = retention.NewRetention(gw.Store, gw.Audit, func() retention.RetentionConfig { return retention.RetentionConfig(gw.Config().Retention) }, gw.log)
	gw.Events = eventlog.New(gw.Store, gw.eventNode(cfg), gw.Metrics, gw.log)
	gw.Sites = sites.NewRegistry(gw.websitesView(cfg))
	if left := caddy_config.WebsiteSettingsLeft(cfg, gw.Sites.View()); len(left) > 0 {
		gw.log.Warn("schild.yaml has settings under websites for an id that no website has; they apply to no website. A website is named by the first host of its block", "ids", strings.Join(left, ", "))
	}
	gw.Events.Sites = gw.Sites
	// Test lab evaluation: mirror local events as an NDJSON file for the
	// evaluator. Never in release builds (the file is outside retention).
	if dir := os.Getenv("SCHILD_EVENTS_NDJSON_DIR"); dir != "" {
		if keys.Release {
			gw.log.Warn("SCHILD_EVENTS_NDJSON_DIR is ignored in release builds")
		} else if m, err := eventlog.OpenNDJSONMirror(dir, 256<<20, gw.log); err != nil {
			gw.log.Error("event NDJSON mirror not opened", "dir", dir, "err", err)
		} else {
			gw.Events.Mirror = m
			gw.mirror = m
			gw.log.Warn("TEST LAB: local events are mirrored as NDJSON (full IPs, outside retention)", "dir", dir)
		}
	}
	return nil
}

// makeResolver sets up who the client of a request is, for the hot path, the dashboard and
// the agent API.
func (gw *Gateway) makeResolver(cfg *config.Site) error {
	resolver, err := clientip.New(cfg.Ingress.TrustedProxies, cfg.Ingress.ClientIPHeaders)
	if err != nil {
		return err
	}
	if broad := resolver.TooBroad(); len(broad) > 0 {
		// G5, FEAT-01: a too broad trusted proxy list would let anybody pick the
		// client address, so forwarding headers are ignored and every client
		// counts as its TCP peer until it is fixed.
		gw.proxiesTooBroad = true
		gw.log.Error("ingress.trusted_proxies is too broad: forwarding headers are ignored, every client counts as its TCP peer", "ranges", strings.Join(broad, ","))
	}
	gw.resolver = resolver
	return nil
}

// openStored loads the rule exceptions and the stored releases, and creates the
// first-run setup code when no user exists yet.
func (gw *Gateway) openStored(ctx context.Context) error {
	if _, err := gw.loadRuleExceptions(context.Background()); err != nil {
		return err
	}
	if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		gw.Released.Load(xs)
	}
	gw.setupCode = dashboard_access.NewSetupCodeState(ctx, gw.Store)
	return nil
}

// wireManagement makes the modules and puts them to work.
func (gw *Gateway) wireManagement(ctx context.Context, cfg *config.Site) error {
	set, err := gw.makeModules(ctx, gw.opts.Modules, nil)
	if err != nil {
		return err
	}
	gw.useMetrics(set.metrics.Metrics())
	gw.useModules(ctx, set)
	gw.showMonitoring(set)
	localRules := ""
	if set.rules != nil {
		localRules = set.rules.LocalText()
	}
	gw.logConfigChange(ctx, gw.started, "", cfg)
	gw.auditConfigApplied(ctx, cfg)
	// The port of the mesh is held from here on.
	if g := gw.Group(); g != nil {
		if err := g.Open(gw.forGroup()); err != nil {
			return err
		}
	}
	gw.setConfigHash(localRules)
	// Once: a reload replaces the modules these ask. Nothing is written or
	// served before Start.
	gw.Events.OnWritten = gw.eventsWritten
	return nil
}

// useMetrics has the parts of the gateway that are no modules count in the metrics of the
// module. Once: it has the same ones in every config, and nothing runs yet that counts.
func (gw *Gateway) useMetrics(m *metrics.Metrics) {
	gw.Metrics = m
	gw.Events.UseMetrics(m)
}
