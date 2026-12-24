package caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// IngressOptions describe the operator's Caddyfile (schild.yaml ingress,
// ADR-0014).
type IngressOptions struct {
	// Caddyfile is the absolute path of the operator's Caddyfile.
	Caddyfile string
	// Body, when not nil, is the text to use in place of the file's
	// (the Caddyfile with the dynamic routes). Imports stay relative to Caddyfile.
	Body []byte
	// Storage is ingress.storage: the Caddy storage root for certificates
	// and ACME state. It wins over a storage option in the Caddyfile.
	Storage string
	// DefaultStorage is used when neither ingress.storage nor the Caddyfile
	// set a storage (schild data dir/caddy).
	DefaultStorage string
	// Unprotected is ingress.unprotected_sites: hosts that may reach a
	// backend without the schild directive.
	Unprotected []string
	// Cluster is cluster.enabled (ADR-0010): the proxy protocol then needs
	// an allow list (ProxyProtocolOpen).
	Cluster bool
	// Grace is cluster.drain.grace_s: how long a stop waits for running
	// requests when the Caddyfile sets no grace_period.
	Grace time.Duration
	// TrustedProxies is ingress.trusted_proxies (a warning when Caddy does
	// not share it, see TrustedProxiesWarning).
	TrustedProxies []string
	// ExposeServerHeaders is ingress.expose_server_headers: keep Server and Via.
	ExposeServerHeaders bool
	// Loaded are the modules that change the config, by their ID.
	Loaded map[string]modules.SchildServiceFactory
}

// Ingress is an adapted and checked Caddyfile, ready for Load.
type Ingress struct {
	// JSON is the Caddy config: the stock adapter's output with the admin
	// API disabled and the storage root set.
	JSON []byte
	// StorageRoot is the effective Caddy storage root.
	StorageRoot string
	// Check is the result of the directive check.
	Check CaddyfileCheck
}

// CaddyfileCheck is the result of the directive check on the adapted config.
type CaddyfileCheck struct {
	Sites    []SiteCheck `json:"sites"`
	Errors   []string    `json:"errors,omitempty"`
	Warnings []string    `json:"warnings,omitempty"`
	// RollDisabled are the log files written with roll_disabled (one
	// log_roll_disabled warning each, ADR-0011); the CLI prints a logrotate rule
	// for them.
	RollDisabled []string `json:"-"`
}

// Err returns the errors as one error (nil without errors).
func (c *CaddyfileCheck) Err() error {
	if len(c.Errors) == 0 {
		return nil
	}
	return fmt.Errorf("caddyfile: %s", strings.Join(c.Errors, "; "))
}

// SiteCheck is one site block (one top-level route of one server).
type SiteCheck struct {
	Server string   `json:"server"`
	Hosts  []string `json:"hosts"`
	// Schild: the site uses the schild directive in front of everything it
	// serves.
	Schild bool `json:"schild"`
	// Listed: every host is in ingress.unprotected_sites.
	Listed bool `json:"listed,omitempty"`
	// Backends are reverse_proxy / php_fastcgi handlers reached without
	// schild; Files is true when file_server is reached without schild.
	Backends []string `json:"backends,omitempty"`
	Files    bool     `json:"files,omitempty"`
	// Errors: the entry is a handle_errors route of the server.
	Errors bool `json:"errors,omitempty"`
	// Guarded: schild runs in the site and no backend is reached without
	// it, also when schild is not at the top but in every branch (each
	// handle / handle_path that reaches a backend runs schild first). The
	// validator accepts such a site, so the website derivation counts it
	// as running schild.
	Guarded bool `json:"-"`
	// Reason explains a refusal that is not obvious from Backends.
	Reason string `json:"reason,omitempty"`
}

// Name is the site's display name.
func (s SiteCheck) Name() string {
	if len(s.Hosts) == 0 {
		return "every host on server " + s.Server
	}
	return strings.Join(s.Hosts, ", ")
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

// PrepareIngress adapts the operator's Caddyfile, sets the storage root, lets
// the modules change their part, checks that every site that reaches a backend
// uses the schild directive (unless listed as unprotected), and disables the
// admin API. What the core checks and hardens comes after the modules, so none
// of them can take the protection off a site. With check errors it returns the
// Ingress (for the report) and an error. Automatic HTTPS and the storage checks
// stay as the Caddyfile says.
func PrepareIngress(o IngressOptions) (*Ingress, error) {
	if o.Caddyfile == "" {
		return nil, errors.New("caddyfile: ingress.caddyfile is not set")
	}
	raw, warns, err := adaptCaddyfile(o.Caddyfile, o.Body)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	replaced, err := applyIngressStorage(m, o)
	if err != nil {
		return nil, err
	}
	if err := changeByModules(o.Loaded, m); err != nil {
		return nil, err
	}
	changed, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	ing := &Ingress{StorageRoot: storageRootOf(m)}
	if ing.Check, err = checkAdaptedIngress(changed, warns, o); err != nil {
		return nil, err
	}
	if err := hardenAdaptedIngress(m, changed, ing, o); err != nil {
		return nil, err
	}
	ing.Check.Warnings = append(ing.Check.Warnings, replaced...)
	ing.JSON, err = json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return ing, ing.Check.Err()
}

// checkAdaptedIngress is the directive check on the adapted config, with the
// adapter warnings first and a log_roll_disabled warning per log file.
func checkAdaptedIngress(raw []byte, warns []string, o IngressOptions) (CaddyfileCheck, error) {
	c, err := CheckConfig(raw, o.Unprotected)
	if err != nil {
		return CaddyfileCheck{}, err
	}
	c.Warnings = append(warns, c.Warnings...)
	c.RollDisabled = LogRollDisabled(raw)
	for _, p := range c.RollDisabled {
		c.Warnings = append(c.Warnings, LogRollWarning(p))
	}
	return c, nil
}

// hardenAdaptedIngress refuses unsafe options and disables the admin API.
func hardenAdaptedIngress(m map[string]any, raw []byte, ing *Ingress, o IngressOptions) error {
	if hasHandler(m, "acme_server") {
		return errors.New("caddyfile: acme_server is not available under schild: a gateway obtains certificates and issues none (Caddy's ACME server parses keys and tokens that its clients send, through a library with known flaws, GHSA-mgcc-cww5-fp2q)")
	}
	if a, ok := m["admin"].(map[string]any); ok && a["disabled"] != true {
		ing.Check.Warnings = append(ing.Check.Warnings, "the admin option of the Caddyfile is ignored: the Caddy admin API stays disabled under schild (changes of the Caddyfile: schild reload)")
	}
	if w := trustedProxiesWarning(raw, o.TrustedProxies); w != "" {
		ing.Check.Warnings = append(ing.Check.Warnings, w)
	}
	if o.Cluster {
		if why := ProxyProtocolOpen(m); why != "" {
			return errors.New("caddyfile: cluster.enabled and " + why + ". Anyone who reaches this node could then name any address as theirs, and a block of that address would act on every node of the group. Give proxy_protocol an allow list with the addresses of your load balancers, and no fallback_policy use or require")
		}
	}
	m["admin"] = map[string]any{"disabled": true, "config": map[string]any{"persist": false}}
	caddymodule.LimitConnsOfServers(m)
	refuseEarlyData(m)
	if !o.ExposeServerHeaders {
		hideServerHeaders(m)
	}
	return nil
}

// applyIngressStorage decides the Caddy storage root and writes it into m, with
// what a group needs besides. A storage module that is neither file_system nor
// the cluster storage stays as the Caddyfile has it. warnings say what the
// Caddyfile loses.
func applyIngressStorage(m map[string]any, o IngressOptions) (warnings []string, err error) {
	root := o.Storage
	cur, _ := m["storage"].(map[string]any)
	switch {
	case root != "":
		if cur != nil && (cur["module"] != "file_system" || cur["root"] != root) {
			warnings = append(warnings, "the storage option of the Caddyfile is replaced by ingress.storage "+root)
		}
	case cur != nil:
		if o.Cluster && cur["module"] != "file_system" && cur["module"] != GroupStorage {
			return nil, errors.New("caddyfile: cluster.enabled and a storage module of its own in the Caddyfile: in a group schild shares the certificates itself, remove the storage option")
		}
		if cur["module"] != "file_system" && cur["module"] != GroupStorage {
			return nil, nil
		}
		root, _ = cur["root"].(string)
	default:
		root = o.DefaultStorage
	}
	if root == "" {
		return nil, errors.New("caddyfile: no storage root (set ingress.storage)")
	}
	m["storage"] = map[string]any{"module": "file_system", "root": root}
	if o.Cluster {
		applyClusterIngress(m, root, o)
	}
	return warnings, nil
}

// storageRootOf is the root of the storage in m, "" for a storage module schild does not
// know.
func storageRootOf(m map[string]any) string {
	storage, _ := m["storage"].(map[string]any)
	if storage["module"] != "file_system" && storage["module"] != GroupStorage {
		return ""
	}
	root, _ := storage["root"].(string)
	return root
}

// GroupStorage is the storage a group shares its certificates with, as
// caddy.storage.<GroupStorage>. The module schild.cluster brings it.
const GroupStorage = "schild_cluster"

// applyClusterIngress sets the group storage: the same files, and the group
// next to them (feature/cluster/caddymodule), with shared TLS session ticket keys and the
// drain grace of the cluster config.
func applyClusterIngress(m map[string]any, root string, o IngressOptions) {
	m["storage"] = map[string]any{"module": GroupStorage, "root": root}
	shareTicketKeys(m)
	if apps, _ := m["apps"].(map[string]any); apps != nil && o.Grace > 0 {
		if h, _ := apps["http"].(map[string]any); h != nil {
			if _, set := h["grace_period"]; !set {
				h["grace_period"] = o.Grace.String()
			}
		}
	}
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

// refuseEarlyData turns off QUIC 0-RTT on every server. Caddy allows it unless a
// server says otherwise, and early data can be replayed: a captured request
// would run again, and before the handshake completes the client address is
// not proven yet.
func refuseEarlyData(m map[string]any) {
	apps, _ := m["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ := h["servers"].(map[string]any)
	for _, s := range servers {
		if server, ok := s.(map[string]any); ok {
			server["allow_0rtt"] = false
		}
	}
}

// hideServerHeaders removes Server and Via from the answers of every server (FEAT-01).
// Caddy sets Server before any route runs, so the first handler takes it off the
// header map at once, which also covers an answer of the error path. The second
// acts when the answer is written: Via and the backend's Server come later.
func hideServerHeaders(m map[string]any) {
	apps, _ := m["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ := h["servers"].(map[string]any)
	for _, s := range servers {
		server, ok := s.(map[string]any)
		if !ok {
			continue
		}
		routes, _ := server["routes"].([]any)
		server["routes"] = append([]any{serverHeadersRoute()}, routes...)
	}
}

// serverHeadersRoute is the route hideServerHeaders puts in front.
func serverHeadersRoute() map[string]any {
	return map[string]any{"handle": []any{
		map[string]any{"handler": "headers", "response": map[string]any{"delete": []any{"Server"}}},
		map[string]any{"handler": "headers", "response": map[string]any{"delete": []any{"Server", "Via"}, "deferred": true}},
	}}
}

// trustedProxiesWarning: ingress.trusted_proxies drives schild's own client
// attribution in every mode, but in ingress mode Caddy reads its proxies from
// the Caddyfile. Without them there, Caddy replaces X-Forwarded-For towards
// the backend with the proxy's address. Loopback entries (the default) do not
// matter: nothing forwards through them in ingress mode.
func trustedProxiesWarning(cfgJSON []byte, trusted []string) string {
	external := false
	for _, c := range trusted {
		if p, err := netip.ParsePrefix(c); err == nil && !p.Addr().IsLoopback() {
			external = true
		}
	}
	if !external {
		return ""
	}
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					TrustedProxies json.RawMessage `json:"trusted_proxies"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if json.Unmarshal(cfgJSON, &c) != nil {
		return ""
	}
	for _, s := range c.Apps.HTTP.Servers {
		if len(s.TrustedProxies) == 0 {
			return "ingress.trusted_proxies only sets the client address schild sees; the Caddyfile has no trusted_proxies, so the backend gets the proxy's address in X-Forwarded-For. Add `servers { trusted_proxies static ... }` to the global options with the same ranges"
		}
	}
	return ""
}

// ValidateIngress provisions the prepared config without starting it, as
// `caddy validate` does (modules, TLS policies, log writers), with a
// temporary storage root so that validation never touches certificates.
// The temporary directory is made in the system's temp directory, else in
// the first of fallbackDirs that allows it (a container with a read-only
// root file system has no writable /tmp, but a data volume); it is removed
// again.
func ValidateIngress(ing *Ingress, fallbackDirs ...string) error {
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

// ProxyProtocolOpen reports why a proxy_protocol listener wrapper of the
// adapted config believes a PROXY header of a sender the operator did not
// name: it has no allow list, or its fallback policy uses the header of
// senders outside the list (USE, REQUIRE). Empty: no such wrapper.
//
// In a group this is refused (ADR-0010, G5): a block follows the client
// address, and a block of the group acts on every node.
func ProxyProtocolOpen(m map[string]any) string {
	apps, _ := m["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	servers, _ := h["servers"].(map[string]any)
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		server, _ := servers[name].(map[string]any)
		wrappers, _ := server["listener_wrappers"].([]any)
		for _, w := range wrappers {
			pp, _ := w.(map[string]any)
			if pp["wrapper"] != "proxy_protocol" {
				continue
			}
			if allow, _ := pp["allow"].([]any); len(allow) == 0 {
				return "proxy_protocol has no allow list"
			}
			switch policy, _ := pp["fallback_policy"].(string); strings.ToUpper(policy) {
			case "USE", "REQUIRE":
				return "proxy_protocol has fallback_policy " + strings.ToLower(policy) + ", which takes the header of senders outside its allow list"
			}
		}
	}
	return ""
}

// shareTicketKeys lets the nodes of a group share the keys of TLS session
// tickets through the storage (Caddy's distributed key source), so a visitor
// resumes a TLS session on whichever node the balancer picks. A Caddyfile
// that sets session tickets itself is left as it is.
func shareTicketKeys(m map[string]any) {
	apps, _ := m["apps"].(map[string]any)
	if apps == nil {
		return
	}
	t, _ := apps["tls"].(map[string]any)
	if t == nil {
		t = map[string]any{}
		apps["tls"] = t
	}
	if _, set := t["session_tickets"]; !set {
		t["session_tickets"] = map[string]any{"key_source": map[string]any{"provider": "distributed"}}
	}
}
