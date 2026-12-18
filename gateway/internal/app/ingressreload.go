package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/hotpath/caddymod"
	"github.com/deutschland-schild/schild/gateway/internal/ingressfile"
	"github.com/deutschland-schild/schild/gateway/internal/sites"
)

// runningIngress is the Caddyfile this gateway runs with, and the lock of
// its reloads. A reload and the stop of Caddy never overlap.
type runningIngress struct {
	mu      sync.Mutex
	json    []byte // the config Caddy runs; nil before the start and from the stop on
	storage string
	sha     string // SHA-256 of the Caddyfile text that runs, hex
	// text is the Caddyfile text that runs. It is what the declarative
	// routes are put behind (loadRoutes): the data directory may hold
	// another text after a load that was not stored (IngressNotStored), and
	// ingress.caddyfile may have changed since it was read.
	text []byte
	// legacyRoutes is the text of the route blocks a build before the
	// header line with a digest wrote behind the Caddyfile that runs, when
	// the start found them to be the routes this gateway holds
	// (routesInForce). "" from the first load of the routes on.
	legacyRoutes string
}

// started: Caddy runs ing, adapted from text. then runs before the first
// reload can: the audit entry of the start, so the digests stay in order.
func (r *runningIngress) started(ing *caddymod.Ingress, text []byte, then func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.json, r.storage, r.sha, r.text = ing.JSON, ing.StorageRoot, textSHA(text), text
	then()
}

// SentCaddyfilePath is where the gateway keeps the Caddyfile that `schild
// ingress load` sent (D106). While the file is there, it is the Caddyfile in
// force: a start and a reload read it in place of ingress.caddyfile, which
// schild never writes.
func SentCaddyfilePath(dataDir string) string {
	return ingressfile.SentPath(dataDir)
}

// SentCaddyfile is the text of SentCaddyfilePath, nil when there is none. A
// file that is there and cannot be read is an error: the gateway must not
// fall back to another Caddyfile without a word.
func SentCaddyfile(dataDir string) ([]byte, error) {
	text, err := os.ReadFile(SentCaddyfilePath(dataDir))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("the Caddyfile sent with schild ingress load: %w", err)
	case len(bytes.TrimSpace(text)) == 0:
		return nil, fmt.Errorf("the Caddyfile sent with schild ingress load is empty: %s. Send it again, or remove the file to start with ingress.caddyfile", SentCaddyfilePath(dataDir))
	}
	return text, nil
}

// CaddyfileInForce is the text a start reads: the sent Caddyfile, else the
// file of schild.yaml.
func CaddyfileInForce(cfg *config.Site, dataDir string) (text []byte, sent bool, err error) {
	if text, err = SentCaddyfile(dataDir); err != nil || text != nil {
		return text, text != nil, err
	}
	text, err = os.ReadFile(cfg.Ingress.Caddyfile)
	return text, false, err
}

func textSHA(text []byte) string {
	h := sha256.Sum256(text)
	return hex.EncodeToString(h[:])
}

// The codes of an IngressError: a closed list, for programs that send a
// Caddyfile.
const (
	IngressNotIngress   = "not_ingress"       // schild.yaml has no ingress.caddyfile
	IngressBusy         = "busy"              // the gateway starts or stops: try again
	IngressInvalid      = "invalid_caddyfile" // empty, too large, or Caddy cannot read it
	IngressCheckRefused = "check_refused"     // a check of schild, e.g. a site without the directive
	IngressNeedsRestart = "needs_restart"     // other listen addresses or certificate storage
	IngressLocked       = "website_locked"    // a website would leave an access lock or the maintenance mode
	IngressChanged      = "changed_while_read"
	IngressNotWritable  = "not_writable"  // schild cannot write into its data directory; nothing changed
	IngressCaddyRefused = "caddy_refused" // Caddy refused the config after the checks of schild
	// IngressNotStored: the Caddyfile runs, and the data directory does not
	// hold it. A start reads the one before.
	IngressNotStored = "not_stored"
	// IngressNotAudited: the Caddyfile runs and is stored, and its entry in
	// the audit log could not be written. With not_stored the only codes
	// after which the running Caddyfile is the new one.
	IngressNotAudited = "not_audited"
)

// IngressError is a refusal of ReloadIngress, LoadIngress or CheckIngress.
type IngressError struct {
	Code string
	Err  error
}

func (e *IngressError) Error() string { return e.Err.Error() }
func (e *IngressError) Unwrap() error { return e.Err }

func refused(code string, err error) error { return &IngressError{Code: code, Err: err} }

// IngressCode is the code of err, "" when it has none.
func IngressCode(err error) string {
	var e *IngressError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// stop waits for a reload that runs and refuses every later one.
func (r *runningIngress) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.json = nil
}

// IngressReload is the result of ReloadIngress.
type IngressReload struct {
	// Unchanged: the Caddyfile gives the config that runs, nothing was
	// loaded.
	Unchanged bool
	// Checked: the Caddyfile passed the checks and nothing was written or
	// loaded (CheckIngress).
	Checked  bool
	Websites int
	Warnings []string
	// SHA256 of the Caddyfile text in force after the call, hex: the new
	// one after a load, the running one after a refusal or a check.
	SHA256 string
	// NotAudited: the Caddyfile is in force, and its entry in the audit
	// log could not be written (IngressCommand).
	NotAudited error
	// config is the config Caddy runs after the call; nil when nothing was
	// put in force.
	config []byte
}

// ReloadIngress reads the Caddyfile again and puts it in force without a
// restart (D106). Everything a start checks is checked before anything
// changes; on an error the running Caddyfile stays. Requests that run end
// with the Caddyfile they started with. The gate, its counters and the state
// of a group do not notice.
//
// What it refuses, because it needs a restart: other listen addresses,
// another certificate storage. And a change that takes a website, or a host
// of it, out of an access lock or a maintenance mode that is on.
//
// It reads the Caddyfile in force: the one `schild ingress load` sent, when
// there is one, else ingress.caddyfile.
func (a *App) ReloadIngress(force bool) (IngressReload, error) {
	return a.swapIngress(nil, fromInForce, force, false, nil)
}

// ReloadIngressFile is ReloadIngress for ingress.caddyfile, whatever is in
// force. A sent Caddyfile is dropped after the file loaded.
func (a *App) ReloadIngressFile(force bool) (IngressReload, error) {
	return a.swapIngress(nil, fromFile, force, false, nil)
}

// Where the text of a reload comes from.
const (
	fromInForce = iota // the sent Caddyfile, else the file
	fromFile           // ingress.caddyfile; the sent Caddyfile is dropped
	fromText           // the request; it becomes the sent Caddyfile
	// fromRoutes: the Caddyfile that runs with the declarative routes behind
	// it, composed once the lock of the ingress is held (loadRoutes). It
	// becomes the sent Caddyfile, as fromText.
	fromRoutes
)

// CheckIngress runs the checks of LoadIngress on text and changes nothing.
// The provisioning of Caddy is not part of it: that happens at the load.
func (a *App) CheckIngress(text []byte) (IngressReload, error) {
	return a.swapIngress(text, fromText, false, true, nil)
}

// CheckIngressReload runs the checks of ReloadIngress (file: of
// ReloadIngressFile) and changes nothing.
func (a *App) CheckIngressReload(file bool) (IngressReload, error) {
	if file {
		return a.swapIngress(nil, fromFile, false, true, nil)
	}
	return a.swapIngress(nil, fromInForce, false, true, nil)
}

func sendable(text []byte) error {
	switch {
	case len(bytes.TrimSpace(text)) == 0:
		return refused(IngressInvalid, errors.New("the Caddyfile is empty"))
	case len(text) > MaxCaddyfile:
		return refused(IngressInvalid, fmt.Errorf("the Caddyfile has %d bytes, more than %d", len(text), MaxCaddyfile))
	case !utf8.Valid(text):
		// The text travels as JSON, which would replace such a byte.
		return refused(IngressInvalid, errors.New("the Caddyfile is not valid UTF-8"))
	}
	return nil
}

// MaxCaddyfile bounds the text LoadIngress takes.
const MaxCaddyfile = 8 << 20

// LoadIngress puts text in force as the Caddyfile of this gateway and keeps
// it in the data directory (`schild ingress load`, D106). It is ReloadIngress
// for a text that comes with the request: the same checks and refusals.
// ingress.caddyfile is not written. From now on a start and a reload read
// the sent text, until ReloadIngressFile. Files the text imports are read on
// this host, relative to ingress.caddyfile.
func (a *App) LoadIngress(text []byte, force bool) (IngressReload, error) {
	return a.swapIngress(text, fromText, force, false, nil)
}

// IngressCall is what a command asks of the Caddyfile in force.
type IngressCall struct {
	// Load: Text is put in force (LoadIngress); else a reload.
	Load bool
	Text []byte
	// File: the reload reads ingress.caddyfile (ReloadIngressFile).
	File bool
	// Force, Check: as the flags of the commands.
	Force, Check bool
}

// IngressCommand is ReloadIngress, ReloadIngressFile, LoadIngress or one of
// the checks for a command: a call that puts another config in force writes
// config.apply with the operation and the actor of by (contracts/audit.md
// section 4). The entry is written before the next call starts, so the
// digests of two calls are stored in the order of their loads. It has time
// of its own: the call may have used up the time of ctx.
func (a *App) IngressCommand(ctx context.Context, by auditlog.Origin, c IngressCall) (IngressReload, error) {
	audit := &ingressAudit{ctx: ctx, by: by}
	switch {
	case c.Load:
		return a.swapIngress(c.Text, fromText, c.Force, c.Check, audit)
	case c.File:
		return a.swapIngress(nil, fromFile, c.Force, c.Check, audit)
	}
	return a.swapIngress(nil, fromInForce, c.Force, c.Check, audit)
}

type ingressAudit struct {
	ctx context.Context
	by  auditlog.Origin
}

func (a *App) swapIngress(body []byte, from int, force, check bool, audit *ingressAudit) (IngressReload, error) {
	return a.swapIngressOf(body, nil, from, force, check, audit)
}

// swapIngressOf is swapIngress. With from fromRoutes the text is not an
// argument: compose makes it from the Caddyfile that runs, with the lock of
// the ingress held. So no other load comes between the reading of that
// Caddyfile and the swap, and a load of the routes never puts an older
// Caddyfile back in force. compose returns nothing true when there is
// nothing to load.
func (a *App) swapIngressOf(body []byte, compose func(inForce []byte, legacyRoutes string) (text []byte, nothing bool), from int, force, check bool, audit *ingressAudit) (IngressReload, error) {
	cfg := a.Config()
	if !cfg.CaddyIngress() {
		return IngressReload{}, refused(IngressNotIngress, errors.New("schild.yaml has no ingress.caddyfile, there is nothing to reload"))
	}
	a.ingress.mu.Lock()
	defer a.ingress.mu.Unlock()
	routesLoad := from == fromRoutes
	if routesLoad {
		inForce, err := a.textInForceLocked()
		if err != nil {
			return IngressReload{SHA256: a.ingress.sha}, refused(IngressInvalid, err)
		}
		var nothing bool
		if body, nothing = compose(inForce, a.ingress.legacyRoutes); nothing {
			return IngressReload{SHA256: a.ingress.sha}, nil
		}
		from = fromText
	}
	if a.ingress.json == nil || a.Draining() {
		// A gateway that stops still runs its Caddyfile.
		return IngressReload{SHA256: a.ingress.sha}, refused(IngressBusy, errors.New("this gateway is starting or stopping"))
	}
	if from == fromText {
		if err := sendable(body); err != nil {
			// A refusal names the Caddyfile that stays in force.
			return IngressReload{SHA256: a.ingress.sha}, err
		}
	}
	res, err := a.reloadIngress(body, from, force, check)
	res.SHA256 = a.ingress.sha
	if routesLoad && (err == nil || IngressCode(err) == IngressNotStored) {
		// What runs has the header line of this build, or no routes.
		a.ingress.legacyRoutes = ""
	}
	if !check && !res.Unchanged && (res.config != nil || IngressCode(err) == IngressNotStored) && !routesLoad {
		// Another Caddyfile is in force, and this call is not the load of
		// the declarative routes: they may not run any more. Their look
		// loads them behind it (syncRoutes). The call says so itself: a
		// flag of the gateway would let a load of the routes that runs at
		// the same moment hide this one.
		a.routes.replaced.Store(true)
	}
	if audit != nil && res.config != nil {
		actx, cancel := context.WithTimeout(context.WithoutCancel(audit.ctx), auditWait)
		res.NotAudited = a.auditCaddyConfig(actx, res.config, audit.by)
		cancel()
		if res.NotAudited != nil {
			a.log.Error("audit entry not written, the Caddyfile is in force", "operation", audit.by.Operation, "err", res.NotAudited)
		}
	}
	if check {
		// A question, not a change: nothing for the log.
		return res, err
	}
	sent := from == fromText
	switch {
	case IngressCode(err) == IngressNotStored:
		a.log.Error("ingress: the Caddyfile runs and is not stored, a start reads the one before", "caddyfile", cfg.Ingress.Caddyfile, "sent", sent, "err", err)
		return res, err
	case err != nil:
		a.log.Error("ingress: the Caddyfile was not reloaded, the running one stays", "caddyfile", cfg.Ingress.Caddyfile, "sent", sent, "code", IngressCode(err), "err", err)
		return res, err
	}
	for _, w := range res.Warnings {
		a.log.Warn("ingress: "+w, "caddyfile", cfg.Ingress.Caddyfile)
	}
	if res.Unchanged {
		a.log.Info("ingress: Caddyfile unchanged, nothing loaded", "caddyfile", cfg.Ingress.Caddyfile, "sent", sent)
		return res, nil
	}
	a.log.Info("ingress: Caddyfile reloaded", "caddyfile", cfg.Ingress.Caddyfile, "websites", res.Websites, "sent", sent)
	return res, nil
}

// textInForceLocked is the Caddyfile text that runs; before the start of
// Caddy, the text a start reads. Called with the lock of the ingress held.
func (a *App) textInForceLocked() ([]byte, error) {
	if a.ingress.text != nil {
		return a.ingress.text, nil
	}
	text, _, err := CaddyfileInForce(a.Config(), a.dataDir)
	return text, err
}

// reloadIngress checks and loads the Caddyfile: body (fromText), the text in
// force or the file.
func (a *App) reloadIngress(body []byte, from int, force, check bool) (IngressReload, error) {
	cfg := a.Config()
	var res IngressReload
	inForce, err := SentCaddyfile(a.dataDir)
	if from == fromInForce {
		if err != nil {
			return res, refused(IngressInvalid, err)
		}
		// nil: the file.
		body = inForce
	}
	ing, err := ingressFor(cfg, a.dataDir, body)
	if ing != nil {
		res.Warnings = ing.Check.Warnings
	}
	if err != nil {
		// With an Ingress the Caddyfile was read and a check of schild
		// refused it.
		if ing != nil {
			return res, refused(IngressCheckRefused, err)
		}
		return res, refused(IngressInvalid, err)
	}
	if from == fromInForce && body != nil {
		res.Warnings = append(res.Warnings, "the Caddyfile sent with schild ingress load is in force, "+cfg.Ingress.Caddyfile+" was not read. schild ingress reload -file goes back to the file")
	}
	// As at a start: a lost token must not stop a change of other websites,
	// so it is a warning of the command and not a refusal.
	for _, p := range caddymod.DNSTokenProblems(ing.JSON) {
		res.Warnings = append(res.Warnings, p+"; schild obtains or renews no certificate that needs this token. Fix it and run schild ingress reload -force")
	}
	if ing.StorageRoot != a.ingress.storage {
		return res, refused(IngressNeedsRestart, fmt.Errorf("the certificate storage changes from %s to %s, that needs a restart", a.ingress.storage, ing.StorageRoot))
	}
	if err := sameListeners(a.ingress.json, ing.JSON); err != nil {
		return res, refused(IngressNeedsRestart, err)
	}
	cur := a.Sites.View()
	next := deriveWebsitesOf(cfg, a.dataDir, cur, body)
	if notDerived(next) {
		return res, refused(IngressCheckRefused, fmt.Errorf("the websites cannot be read from the Caddyfile: %w", next.Err))
	}
	if next.Err != nil {
		res.Warnings = append(res.Warnings, "a Caddyfile block is no website (dropped), the other websites stay: "+next.Err.Error())
	}
	// The websites come from a second reading: of the file, and of the files
	// a sent text imports. Both readings have to give the same.
	if again, err := ingressFor(cfg, a.dataDir, body); err != nil || !bytes.Equal(again.JSON, ing.JSON) {
		return res, refused(IngressChanged, errors.New("the Caddyfile or a file it imports changed while it was read, run the command again"))
	}
	// No lock is set between the check and the load.
	a.accessMu.Lock()
	defer a.accessMu.Unlock()
	if ing.JSON, err = caddymod.BindWebsites(ing.JSON, next.Set.RouteWebsite); err != nil {
		return res, refused(IngressCheckRefused, err)
	}
	gone, err := a.lockedAndGone(cur, next, ing.JSON)
	if err != nil {
		return res, refused(IngressCheckRefused, err)
	}
	if len(gone) > 0 {
		return res, refused(IngressLocked, fmt.Errorf("the access lock or the maintenance mode is on for %s, and the new Caddyfile changes how its names are served. While it is on, every block that serves a name of the website stays as it is: its own blocks, and a block that shares a name with it (a wildcard host, the block without a host). So do the settings of its server and the TLS settings for its names. End it first (schild lock off WEBSITE, the maintenance mode in the dashboard), or leave these blocks as they are", strings.Join(gone, ", ")))
	}
	res.Websites = len(next.Websites())
	if left := a.settingsLeft(cur, next); len(left) > 0 {
		res.Warnings = append(res.Warnings, "no website has the name "+strings.Join(left, ", ")+" any more, so its browser check and its crawler rules apply to no website. A website is named by the first host of its block: keep that host first, or set them again for the new name")
	}
	if left := websiteSettingsLeft(cfg, next); len(left) > 0 {
		res.Warnings = append(res.Warnings, "schild.yaml has settings under websites for "+strings.Join(left, ", ")+", and no website has that id, so they apply to no website. A website is named by the first host of its block: keep that host first, or change the id in schild.yaml")
	}
	if check {
		res.Checked = true
		res.Unchanged = bytes.Equal(ing.JSON, a.ingress.json)
		return res, nil
	}
	text := body
	if text == nil {
		// The reload read the file twice and found the same.
		text, _ = os.ReadFile(cfg.Ingress.Caddyfile)
	}
	// A sent text is written next to its place before Caddy takes the
	// config, and takes its place after. So a refusal of Caddy has nothing
	// to put back, and a full disk is found before anything changes.
	store := func() error { return nil }
	switch from {
	case fromText:
		staged, err := stageSent(a.dataDir, body)
		if err != nil {
			return res, refused(IngressNotWritable, fmt.Errorf("the Caddyfile passed the checks, and schild cannot keep it in its data directory: %w. Nothing was changed", err))
		}
		defer os.Remove(staged) // gone after the rename
		store = func() error { return putInPlace(staged, SentCaddyfilePath(a.dataDir)) }
	case fromFile:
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
	}
	notStored := func(err error) error {
		return refused(IngressNotStored, fmt.Errorf("the Caddyfile runs, and schild could not store that in its data directory: %w. A start may read the Caddyfile that was in force before. Run the command again", err))
	}
	if !force && bytes.Equal(ing.JSON, a.ingress.json) {
		res.Unchanged = true
		a.ingress.sha, a.ingress.text = textSHA(text), text
		res.config = a.ingress.json
		if err := store(); err != nil {
			return res, notStored(err)
		}
		return res, nil
	}
	commit, rollback := a.Sites.Swap(next)
	if err := caddymod.Load(ing.JSON); err != nil {
		rollback()
		return res, refused(IngressCaddyRefused, fmt.Errorf("load Caddyfile %s: %w", cfg.Ingress.Caddyfile, err))
	}
	commit()
	a.ingress.json, a.ingress.sha, a.ingress.text = ing.JSON, textSHA(text), text
	res.config = ing.JSON
	if err := store(); err != nil {
		return res, notStored(err)
	}
	return res, nil
}

// testPutInPlace, in tests, runs before a staged file takes its place; its
// error is the error of that step.
var testPutInPlace atomic.Pointer[func(path string) error]

// stageSent writes text to a new file next to SentCaddyfilePath and returns
// its name.
func stageSent(dataDir string, text []byte) (string, error) {
	dir := filepath.Dir(SentCaddyfilePath(dataDir))
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		// The new directory lasts over a power loss.
		if err := syncDir(dataDir); err != nil {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(dir, ".sent-*")
	if err != nil {
		return "", err
	}
	_, err = tmp.Write(text)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// putInPlace renames staged to path in one step and syncs the directory, so
// that the name holds after a power loss.
func putInPlace(staged, path string) error {
	if f := testPutInPlace.Load(); f != nil {
		if err := (*f)(path); err != nil {
			return err
		}
	}
	if err := os.Rename(staged, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes a rename or a removal in dir last over a power loss. An
// error means a start may read what was there before.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// removeStaged removes what a load that did not end left next to
// SentCaddyfilePath, at a start.
func removeStaged(dataDir string) {
	dir := filepath.Dir(SentCaddyfilePath(dataDir))
	left, _ := os.ReadDir(dir)
	for _, f := range left {
		if strings.HasPrefix(f.Name(), ".sent-") && f.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, f.Name()))
		}
	}
}

// sameListeners refuses a config that listens elsewhere than the running one.
func sameListeners(running, next []byte) error {
	old, err := caddymod.ListenAddresses(running)
	if err != nil {
		return err
	}
	now, err := caddymod.ListenAddresses(next)
	if err != nil {
		return err
	}
	if slices.Equal(old, now) {
		return nil
	}
	return fmt.Errorf("the listen addresses change from %s to %s, that needs a restart", strings.Join(old, ", "), strings.Join(now, ", "))
}

// lockedAndGone returns the websites with an access lock or a maintenance
// mode that next would not serve as cur does. nextJSON is the config of
// next, with the websites bound. Called with accessMu held.
//
// Such a website has to be served by the same routes as before: everything
// in the config that can decide a request for one of its names stays as it
// is (caddymod.RoutesServing). Comparing the Caddyfile block by block missed
// a way out in every review: the order Caddy gives the blocks, a path, a
// port, a branch without schild, the errors of a block.
func (a *App) lockedAndGone(cur, next *sites.View, nextJSON []byte) ([]string, error) {
	if a.Access == nil {
		return nil, nil
	}
	st := a.Access.State()
	ids := map[string]bool{}
	for id := range st.Entries {
		ids[id] = true
	}
	for id := range st.Maintenance {
		ids[id] = true
	}
	var out []string
	for id := range ids {
		old, ok := cur.Website(id)
		if !ok {
			continue // was not in force before either
		}
		if now, ok := next.Website(id); !ok || now.Protection != websites.Protected {
			out = append(out, id)
			continue
		}
		anyName := cur.ID("") == id
		was, err := caddymod.RoutesServing(a.ingress.json, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		now, err := caddymod.RoutesServing(nextJSON, old.Hosts, anyName)
		if err != nil {
			return nil, err
		}
		// The routes, and the blocks the websites of these names come
		// from: a schild handler without a website of its own looks the
		// Host up in them.
		// The order of the websites decides a name that two wildcard hosts
		// match equally well.
		if !slices.Equal(was, now) ||
			!slices.Equal(caddymod.BlocksServing(cur.Blocks, old.Hosts, anyName), caddymod.BlocksServing(next.Blocks, old.Hosts, anyName)) ||
			!slices.Equal(caddymod.WebsitesServing(cur.Websites(), old.Hosts, anyName), caddymod.WebsitesServing(next.Websites(), old.Hosts, anyName)) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// settingsLeft names the websites of cur that next no longer has and that
// have a browser check or a crawler rule: these follow the name of the
// website, and nothing refuses the change.
func (a *App) settingsLeft(cur, next *sites.View) []string {
	var out []string
	for _, w := range cur.Websites() {
		if _, ok := next.Website(w.ID); ok {
			continue
		}
		if a.HumanCheck != nil && a.HumanCheck.Lookup(w.ID) != nil || a.Crawlers != nil && a.Crawlers.Lookup(w.ID) != nil {
			out = append(out, w.ID)
		}
	}
	return out
}
