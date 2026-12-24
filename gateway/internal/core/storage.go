package core

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// useStorage takes schild.db from the storage of the first config, and reads what the core
// itself keeps in it. site are the settings of that config: what people changed of the
// retention goes on top of them. The modules read theirs afterwards (Load).
//
// TEMPORARY (RFC-0174): the core needs the database for the events, the audit log, the
// incidents and the summaries, the rule exceptions, the setup code, the notes of its jobs
// and the settings of the retention. Each leaves with the module that takes it over.
func (gw *Gateway) useStorage(ctx context.Context, from storage.Storage, site *config.Site) error {
	if gw.Store != nil {
		return nil // a reload: it is the same database
	}
	gw.Store = from.Database()
	if gw.membership != nil {
		// From the start: no release on this node goes without its lift for
		// the group (store/outbox.go).
		gw.Store.ShareLifts()
	}
	gw.Events.UseStore(gw.Store)
	if err := gw.Audit.Open(ctx, gw.Store, filepath.Join(gw.dataDir, auditlog.FileName)); err != nil {
		return fmt.Errorf("open audit log in %s: %w", gw.dataDir, err)
	}
	gw.retentionRuntime = retention.LoadRuntimeConfig(ctx, gw.Store, gw.log)
	gw.useRuntimeRetention(site)
	if _, err := gw.Store.Get(ctx, installedAtKey); err != nil {
		_ = gw.Store.Put(ctx, installedAtKey, []byte(time.Now().UTC().Format(time.RFC3339)))
	}
	if _, err := gw.loadRuleExceptions(context.Background()); err != nil {
		return err
	}
	if xs, err := gw.Store.ActiveExceptions(ctx, time.Now()); err == nil {
		gw.Released.Load(xs)
	}
	gw.setupCode.Load(ctx, gw.Store)
	return nil
}
