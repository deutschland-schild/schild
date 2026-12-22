package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
)

// ingressComposition is the composed text of a load of the declarative
// routes: compose makes it from the Caddyfile that runs, with the lock of
// the ingress held. It returns nothing true when there is nothing to load.
type ingressComposition struct {
	compose func(inForce []byte, legacyRoutes string) (text []byte, nothing bool)
}

// ingressLog is the context of the outcome an ingress call logs.
type ingressLog struct {
	caddyfile string
	sent      bool
}

// errIngressNothing is the answer of composeRoutesText when there is nothing
// to load: the Caddyfile stays the one in force.
var errIngressNothing = errors.New("the routes have nothing to load")

// logIngressOutcome writes the entry of a call of the ingress: a refusal
// with its code, the warnings of the check and the outcome of the load.
func (a *App) logIngressOutcome(res IngressReload, err error, l ingressLog) {
	switch {
	case IngressCode(err) == IngressNotStored:
		a.log.Error("ingress: the Caddyfile runs and is not stored, a start reads the one before", "caddyfile", l.caddyfile, "sent", l.sent, "err", err)
		return
	case err != nil:
		a.log.Error("ingress: the Caddyfile was not reloaded, the running one stays", "caddyfile", l.caddyfile, "sent", l.sent, "code", IngressCode(err), "err", err)
		return
	}
	for _, w := range res.Warnings {
		a.log.Warn("ingress: "+w, "caddyfile", l.caddyfile)
	}
	if res.Unchanged {
		a.log.Info("ingress: Caddyfile unchanged, nothing loaded", "caddyfile", l.caddyfile, "sent", l.sent)
		return
	}
	a.log.Info("ingress: Caddyfile reloaded", "caddyfile", l.caddyfile, "websites", res.Websites, "sent", l.sent)
}

// auditIngress writes the entry of a config that runs, with time of its own:
// the call may have used up the time of ctx. The error goes into the result,
// the Caddyfile stays in force.
func (a *App) auditIngress(res *IngressReload, audit *ingressAudit) {
	if audit == nil || res.config == nil {
		return
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(audit.ctx), auditWait)
	res.NotAudited = a.auditCaddyConfig(actx, res.config, audit.by)
	cancel()
	if res.NotAudited != nil {
		a.log.Error("audit entry not written, the Caddyfile is in force", "operation", audit.by.Operation, "err", res.NotAudited)
	}
}

// ingressStaysBusy refuses a call while the gateway starts or stops: a
// gateway that stops still runs its Caddyfile.
func (a *App) ingressStaysBusy() (IngressReload, error) {
	if running := a.ingress.now(); running.json == nil || a.Draining() {
		return IngressReload{SHA256: running.sha}, refused(IngressBusy, errors.New("this gateway is starting or stopping"))
	}
	return IngressReload{}, nil
}

// composeRoutesText is the text of a load of the declarative routes, composed
// from the Caddyfile that runs. It reports errIngressNothing when there is
// nothing to load.
func (a *App) composeRoutesText(c *ingressComposition) ([]byte, error) {
	inForce, err := a.textInForceLocked()
	if err != nil {
		return nil, refused(IngressInvalid, err)
	}
	body, nothing := c.compose(inForce, a.ingress.legacyRoutes)
	if nothing {
		return nil, errIngressNothing
	}
	return body, nil
}

// ingressBody is the text a reload reads when it takes the Caddyfile in
// force: the sent Caddyfile, else nil (the file). A sent Caddyfile that
// cannot be read is a refusal, not a fall back to another text.
func (a *App) ingressBody(from int, body []byte) ([]byte, error) {
	if from != fromInForce {
		return body, nil
	}
	inForce, err := SentCaddyfile(a.dataDir)
	if err != nil {
		return nil, refused(IngressInvalid, err)
	}
	// nil: the file.
	return inForce, nil
}

// addIngressWarnings appends the warnings that the Caddyfile in force and
// the DNS tokens of the config give to res.
func (a *App) addIngressWarnings(res *IngressReload, cfg *config.Site, from int, body []byte, ing *caddymod.Ingress) {
	if from == fromInForce && body != nil {
		res.Warnings = append(res.Warnings, "the Caddyfile sent with schild ingress load is in force, "+cfg.Ingress.Caddyfile+" was not read. schild ingress reload --file goes back to the file")
	}
	// As at a start: a lost token must not stop a change of other websites,
	// so it is a warning of the command and not a refusal.
	for _, p := range caddymod.DNSTokenProblems(ing.JSON) {
		res.Warnings = append(res.Warnings, p+"; schild obtains or renews no certificate that needs this token. Fix it and run schild ingress reload --force")
	}
}

// checkIngressRestart refuses a config that needs a restart: another
// certificate storage or other listen addresses than the running one.
func (a *App) checkIngressRestart(ing *caddymod.Ingress) error {
	running := a.ingress.now()
	if err := sameStorage(running, ing); err != nil {
		return refused(IngressNeedsRestart, err)
	}
	if err := sameListeners(running.json, ing.JSON); err != nil {
		return refused(IngressNeedsRestart, err)
	}
	return nil
}

func sameStorage(running ingressInForce, ing *caddymod.Ingress) error {
	if ing.StorageRoot == running.storage {
		return nil
	}
	return fmt.Errorf("the certificate storage changes from %s to %s, that needs a restart", running.storage, ing.StorageRoot)
}

// addIngressWebsiteWarnings appends the warnings of the websites that next
// dropped settings for and the settings of schild.yaml that match no
// website any more.
func (a *App) addIngressWebsiteWarnings(res *IngressReload, cfg *config.Site, cur, next *sites.View) {
	if left := a.settingsLeft(cur, next); len(left) > 0 {
		res.Warnings = append(res.Warnings, "no website has the name "+strings.Join(left, ", ")+" any more, so its browser check and its crawler rules apply to no website. A website is named by the first host of its block: keep that host first, or set them again for the new name")
	}
	if left := websiteSettingsLeft(cfg, next); len(left) > 0 {
		res.Warnings = append(res.Warnings, "schild.yaml has settings under websites for "+strings.Join(left, ", ")+", and no website has that id, so they apply to no website. A website is named by the first host of its block: keep that host first, or change the id in schild.yaml")
	}
}

// checkIngressServing binds the websites to ing.JSON and refuses a config
// that changes how a locked website is served. Called with accessMu held.
func (a *App) checkIngressServing(res *IngressReload, running ingressInForce, next *sites.View, ing *caddymod.Ingress) error {
	var err error
	if ing.JSON, err = caddymod.BindWebsites(ing.JSON, next.Set.RouteWebsite); err != nil {
		return refused(IngressCheckRefused, err)
	}
	if err := a.checkLocked(running, next, ing.JSON); err != nil {
		return err
	}
	res.Websites = len(next.Websites())
	return nil
}

// checkLocked refuses a config that takes a website with an access lock or a
// maintenance mode out of how it is served. Called with accessMu held.
func (a *App) checkLocked(running ingressInForce, next *sites.View, nextJSON []byte) error {
	gone, err := a.lockedAndGone(running, a.Sites.View(), next, nextJSON)
	if err != nil {
		return refused(IngressCheckRefused, err)
	}
	if len(gone) > 0 {
		return refused(IngressLocked, fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", ")))
	}
	return nil
}

// ingressStoreFor is the step that puts the text in the data directory after
// Caddy took the config. cleanup removes what a load that did not end left.
// A sent text is written next to its place before Caddy takes the config,
// and takes its place after: so a refusal of Caddy has nothing to put back,
// and a full disk is found before anything changes.
func (a *App) ingressStoreFor(from int, body []byte) (store func() error, cleanup func(), err error) {
	store = func() error { return nil }
	cleanup = func() {}
	if from != fromText && from != fromFile {
		return store, cleanup, nil
	}
	if from == fromText {
		staged, err := stageSent(a.dataDir, body)
		if err != nil {
			return nil, nil, refused(IngressNotWritable, fmt.Errorf("the Caddyfile passed the checks, and schild cannot keep it in its data directory: %w. Nothing was changed", err))
		}
		return func() error { return putInPlace(staged, SentCaddyfilePath(a.dataDir)) }, func() { _ = os.Remove(staged) }, nil
	}
	store = func() error {
		err := os.Remove(SentCaddyfilePath(a.dataDir))
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil
		case err != nil:
			return err
		}
		return syncDir(filepath.Dir(SentCaddyfilePath(a.dataDir)))
	}
	return store, cleanup, nil
}

// notStoredIngress is the refusal of a load Caddy took and the data
// directory does not hold.
func notStoredIngress(err error) error {
	return refused(IngressNotStored, fmt.Errorf("the Caddyfile runs, and schild could not store that in its data directory: %w. A start may read the Caddyfile that was in force before. Run the command again", err))
}

// ingressText is the text the reload keeps in the state of the ingress: body,
// or the file when the reload read the file twice and found the same.
func (a *App) ingressText(cfg *config.Site, body []byte) []byte {
	if body != nil {
		return body
	}
	// The reload read the file twice and found the same.
	text, _ := os.ReadFile(cfg.Ingress.Caddyfile)
	return text
}

// commitIngress has Caddy load n and stores its text. Without force a config
// that runs already is only stored. Called with accessMu and the calls lock
// held; unlock gives accessMu back.
func (a *App) commitIngress(res *IngressReload, cfg *config.Site, n *nextIngress, running ingressInForce, force bool, store func() error, unlock func()) error {
	switch {
	case !force && bytes.Equal(n.ing.JSON, running.json):
		res.Unchanged = true
		a.ingress.set(n.ing, n.text)
	case a.opts.Load != nil:
		unlock()
		if err := a.loadThroughCaddy(n, running.sha); err != nil {
			return refused(IngressCaddyRefused, fmt.Errorf("load Caddyfile %s: %w", cfg.Ingress.Caddyfile, err))
		}
	default:
		commit, rollback := a.Sites.Swap(n.view)
		if err := caddymod.Load(n.ing.JSON); err != nil {
			rollback()
			return refused(IngressCaddyRefused, fmt.Errorf("load Caddyfile %s: %w", cfg.Ingress.Caddyfile, err))
		}
		commit()
		a.ingress.set(n.ing, n.text)
	}
	res.config = n.ing.JSON
	if err := store(); err != nil {
		return notStoredIngress(err)
	}
	return nil
}
