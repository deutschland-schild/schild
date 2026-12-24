package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddy_config/site_routes"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

// Ingress is the config made of a Caddyfile.
type Ingress struct {
	// JSON is the Caddy config: the stock adapter's output with the admin
	// API disabled and the storage root set.
	JSON []byte
	// StorageRoot is the effective Caddy storage root.
	StorageRoot string
	// Check is what the report says about the Caddyfile.
	Check CaddyfileCheck
}

// CaddyfileCheck is the report of a Caddyfile: its sites as the operator wrote them, and what
// the core and the modules found.
type CaddyfileCheck struct {
	Sites []site_routes.SiteRoute `json:"sites"`
	// HostsOfModules says which of the sites come from a module.
	HostsOfModules []HostsOfModule `json:"hosts_of_modules,omitempty"`
	Errors         []string        `json:"errors,omitempty"`
	Warnings       []string        `json:"warnings,omitempty"`
	// RollDisabled are the log files written with roll_disabled (one
	// log_roll_disabled warning each, ADR-0011); the CLI prints a logrotate rule
	// for them.
	RollDisabled []string `json:"-"`
}

// ReadCaddyfile reads and adapts a Caddyfile with Caddy's stock Caddyfile
// adapter (imports relative to the file, environment placeholders, global
// options), exactly as `caddy adapt` of the same Caddy version does.
func ReadCaddyfile(path string) ([]byte, []string, error) {
	return adaptCaddyfile(path, nil)
}

// adaptCaddyfile adapts body as the Caddyfile at path; a nil body is read
// from path.
func adaptCaddyfile(path string, body []byte) ([]byte, []string, error) {
	if body == nil {
		var err error
		if body, err = os.ReadFile(path); err != nil {
			return nil, nil, fmt.Errorf("caddyfile: %w", err)
		}
	}
	ad := caddyconfig.GetAdapter("caddyfile")
	if ad == nil {
		return nil, nil, errors.New("caddyfile: adapter not compiled in")
	}
	cfg, warns, err := ad.Adapt(body, map[string]any{"filename": path})
	if err != nil {
		return nil, nil, fmt.Errorf("caddyfile %s: %w", path, err)
	}
	var out []string
	for _, w := range warns {
		out = append(out, w.String())
	}
	return cfg, out, nil
}

// prepare adapts the Caddyfile of the operator, sets the storage root, lets the modules
// change their part, refuses what the core refuses and disables the admin API: that comes
// after the modules, so none of them can open it. body is the text in place of the file's
// (nil: the file), and imports stay relative to the file. Automatic HTTPS and the storage
// checks stay as the Caddyfile says.
func (f ConfigFor) prepare(body []byte) (*Ingress, error) {
	if f.Site.Ingress.Caddyfile == "" {
		return nil, errors.New("caddyfile: ingress.caddyfile is not set")
	}
	raw, warnings, err := adaptCaddyfile(f.Site.Ingress.Caddyfile, body)
	if err != nil {
		return nil, err
	}
	ing := &Ingress{Check: CaddyfileCheck{Warnings: warnings, RollDisabled: LogRollDisabled(raw)}}
	for _, p := range ing.Check.RollDisabled {
		ing.Check.Warnings = append(ing.Check.Warnings, LogRollWarning(p))
	}
	if ing.Check.Sites, err = site_routes.Read(raw); err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	if apps, ok := m["apps"].(map[string]any); ok {
		delete(apps, "schild") // the adapter has read its settings, AddSchild adds the app
	}
	root, replaced, err := f.applyStorage(m)
	if err != nil {
		return nil, err
	}
	if err := f.changeByModules(m); err != nil {
		return nil, err
	}
	ing.StorageRoot = storageRootAfter(m, root)
	if hasHandler(m, "acme_server") {
		return nil, errors.New("caddyfile: acme_server is not available under schild: a gateway obtains certificates and issues none (Caddy's ACME server parses keys and tokens that its clients send, through a library with known flaws, GHSA-mgcc-cww5-fp2q)")
	}
	if a, ok := m["admin"].(map[string]any); ok && a["disabled"] != true {
		ing.Check.Warnings = append(ing.Check.Warnings, "the admin option of the Caddyfile is ignored: the Caddy admin API stays disabled under schild (changes of the Caddyfile: schild reload)")
	}
	m["admin"] = map[string]any{"disabled": true, "config": map[string]any{"persist": false}}
	ing.Check.Warnings = append(ing.Check.Warnings, replaced...)
	ing.JSON, err = json.Marshal(m)
	return ing, err
}

// applyStorage decides the Caddy storage root and writes it into m: ingress.storage, the
// storage option of the Caddyfile, or a folder of the data directory. It returns "" for a
// storage module other than file_system, which stays as the Caddyfile has it. warnings say
// what the Caddyfile loses.
func (f ConfigFor) applyStorage(m map[string]any) (root string, warnings []string, err error) {
	root = f.Site.Ingress.CaddyStorage
	cur, _ := m["storage"].(map[string]any)
	switch {
	case root != "":
		if cur != nil && (cur["module"] != "file_system" || cur["root"] != root) {
			warnings = append(warnings, "the storage option of the Caddyfile is replaced by ingress.storage "+root)
		}
	case cur != nil:
		if cur["module"] != "file_system" {
			return "", nil, nil
		}
		root, _ = cur["root"].(string)
	default:
		root = DefaultStorage(f.DataDir)
	}
	if root == "" {
		return "", nil, errors.New("caddyfile: no storage root (set ingress.storage)")
	}
	m["storage"] = map[string]any{"module": "file_system", "root": root}
	return root, warnings, nil
}

// storageRootAfter is the root of the storage after the changes of the modules, "" for a
// storage without a folder that the core knows. was is the root before them: a module can
// put a storage of its own around that folder, as the group of gateways does.
func storageRootAfter(m map[string]any, was string) string {
	storage, _ := m["storage"].(map[string]any)
	root, _ := storage["root"].(string)
	if storage["module"] == "file_system" || root == was {
		return root
	}
	return ""
}

// hasHandler reports whether a handler of that name appears anywhere in the
// adapted config: routes nest in subroutes, handle_response, errors and
// named routes, so the whole tree is searched.
func hasHandler(v any, name string) bool {
	switch x := v.(type) {
	case map[string]any:
		if h, ok := x["handler"].(string); ok && h == name {
			return true
		}
		for _, e := range x {
			if hasHandler(e, name) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasHandler(e, name) {
				return true
			}
		}
	}
	return false
}

// Validate provisions the prepared config without starting it, as
// `caddy validate` does (modules, TLS policies, log writers), with a
// temporary storage root so that validation never touches certificates.
// The temporary directory is made in the system's temp directory, else in
// the first of fallbackDirs that allows it (a container with a read-only
// root file system has no writable /tmp, but a data volume); it is removed
// again.
func (ing *Ingress) Validate(fallbackDirs ...string) error {
	var m map[string]any
	if err := json.Unmarshal(ing.JSON, &m); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "schild-validate-")
	for _, d := range fallbackDirs {
		if err == nil {
			break
		}
		if d == "" {
			continue
		}
		if t, e := os.MkdirTemp(d, ".schild-validate-"); e == nil {
			tmp, err = t, nil
		}
	}
	if err != nil {
		return fmt.Errorf("no writable place for a temporary directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	m["storage"] = map[string]any{"module": "file_system", "root": tmp}
	if err := discardLogWriters(m); err != nil {
		return err
	}
	quietDefaultLog(m)
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var cfg caddy.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	return gateway_of_config.WithoutGateway(func() error { return caddy.Validate(&cfg) })
}

// DefaultStorage is the Caddy storage root under the schild data dir.
func DefaultStorage(dataDir string) string { return filepath.Join(dataDir, "caddy") }
