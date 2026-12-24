package caddy_config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"

	"github.com/deutschland-schild/schild/gateway/internal/core/caddymodule"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// SiteBlocksOfModules are the site blocks that modules add to the Caddyfile
// (modules.ProvidesSiteBlocks), by the ID of the module. A module without any is not in it.
type SiteBlocksOfModules map[string]string

// HostsOfModule are the hosts of the site blocks one module added, for the report.
type HostsOfModule struct {
	Module string   `json:"module"`
	Hosts  []string `json:"hosts"`
}

// ReadSiteBlocksOfModules asks the modules of the build for the site blocks they add on
// dataDir. It runs in the process of `schild reload` too, where no module of a config is
// made. With an error it returns the blocks of the modules that had none.
func ReadSiteBlocksOfModules(dataDir string) (SiteBlocksOfModules, error) {
	return siteBlocksOf(caddymodule.Modules(), dataDir)
}

func siteBlocksOf(build map[string]modules.SchildServiceFactory, dataDir string) (SiteBlocksOfModules, error) {
	added := SiteBlocksOfModules{}
	var failed []error
	for _, id := range slices.Sorted(maps.Keys(build)) {
		m, ok := build[id].(modules.ProvidesSiteBlocks)
		if !ok {
			continue
		}
		text, err := m.SiteBlocks(dataDir)
		if err != nil {
			failed = append(failed, fmt.Errorf("module %s: %w", id, err))
			continue
		}
		added = added.With(id, text)
	}
	return added, errors.Join(failed...)
}

// With is added with text as the site blocks of module.
func (added SiteBlocksOfModules) With(module, text string) SiteBlocksOfModules {
	next := maps.Clone(added)
	if next == nil {
		next = SiteBlocksOfModules{}
	}
	delete(next, module)
	if text != "" {
		next[module] = text
	}
	return next
}

// Behind is the Caddyfile text with the site blocks behind it. A line above each part names
// the module.
func (added SiteBlocksOfModules) Behind(text []byte) []byte {
	if len(added) == 0 {
		return text
	}
	all := slices.Clone(text)
	for _, id := range added.modules() {
		all = fmt.Appendf(all, "\n\n# The module %s added the site blocks below.\n%s", id, added[id])
	}
	return all
}

func (added SiteBlocksOfModules) modules() []string { return slices.Sorted(maps.Keys(added)) }

// modulesIn are the modules that are in any of all.
func modulesIn(all ...SiteBlocksOfModules) []string {
	var ids []string
	for _, added := range all {
		ids = append(ids, added.modules()...)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// check refuses what is no site block, and a host that two modules name. path is the
// Caddyfile, whose folder an import starts from. A host that the operator names too is up to
// Caddy, which refuses the same address twice.
func (added SiteBlocksOfModules) check(path string) ([]HostsOfModule, error) {
	var all []HostsOfModule
	owner := map[string]string{}
	for _, id := range added.modules() {
		hosts, err := hostsOfSiteBlocks(path, added[id])
		if err != nil {
			return nil, fmt.Errorf("the site blocks of the module %s: %w", id, err)
		}
		for _, host := range hosts {
			if other, taken := owner[host]; taken {
				return nil, fmt.Errorf("the modules %s and %s both add a site block for %s: only one of them can serve it", other, id, hostText(host))
			}
			owner[host] = id
		}
		all = append(all, HostsOfModule{Module: id, Hosts: hosts})
	}
	return all, nil
}

// hostsOfSiteBlocks returns the hosts text names, each once and sorted. "" is a site block for
// every host. text on its own has to be a Caddyfile of site blocks and nothing else.
func hostsOfSiteBlocks(path, text string) ([]string, error) {
	tokens, err := caddyfile.Tokenize([]byte(text), path)
	if err != nil {
		return nil, err
	}
	depth := 0
	for _, token := range tokens {
		switch {
		case token.Text == "{":
			depth++
		case token.Text == "}":
			depth--
		case depth == 0 && strings.HasPrefix(token.Text, "("):
			return nil, fmt.Errorf("the snippet %s: a module adds site blocks only", token.Text)
		}
	}
	blocks, err := caddyfile.Parse(path, []byte(text))
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, block := range blocks {
		switch keys := block.GetKeysText(); {
		case len(keys) == 0:
			return nil, errors.New("global options: a module adds site blocks only")
		case block.IsNamedRoute:
			return nil, fmt.Errorf("the named route %s: a module adds site blocks only", keys[0])
		case !block.HasBraces:
			return nil, fmt.Errorf("the site block %s has no braces", strings.Join(keys, ", "))
		default:
			for _, key := range keys {
				address, err := httpcaddyfile.ParseAddress(key)
				if err != nil {
					return nil, err
				}
				hosts = append(hosts, address.Normalize().Host)
			}
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts), nil
}

func hostText(host string) string {
	if host == "" {
		return "every host"
	}
	return host
}

// checkSiteBlocks refuses site blocks that listen where the Caddyfile text of the operator
// does not. all is the config of both after the changes of the modules: only then the server
// of Caddy's redirects to HTTPS is in it, and its port is open. The config of the Caddyfile
// alone is made for it, only when modules add something.
func (f ConfigFor) checkSiteBlocks(text []byte, added SiteBlocksOfModules, all []byte) error {
	if len(added) == 0 {
		return nil
	}
	alone, err := f.listenAddressesOf(text)
	if err != nil {
		return err
	}
	together, err := ListenAddresses(all)
	if err != nil || slices.Equal(alone, together) {
		return err
	}
	for _, id := range added.modules() {
		with, err := f.listenAddressesOf(SiteBlocksOfModules{id: added[id]}.Behind(text))
		if err == nil && !slices.Equal(alone, with) {
			return fmt.Errorf("the listen addresses change from %s to %s with the site blocks of the module %s: a module opens no address that the Caddyfile does not open",
				strings.Join(alone, ", "), strings.Join(with, ", "), id)
		}
	}
	return fmt.Errorf("the listen addresses change from %s to %s with the site blocks of the modules %s", strings.Join(alone, ", "), strings.Join(together, ", "), strings.Join(added.modules(), ", "))
}

// withoutNewAddresses is added without the site blocks that listen where the Caddyfile text of
// the operator does not. leftOut names them, nil when there are none.
//
// One such site block must not keep a gateway from starting: in a group another gateway can
// have set the route, for a port that only its own Caddyfile opens. A reload is refused
// (Caddyfile.CheckFiles): what the command has read is not what the module has stored.
//
// Any other mistake in text or added is left to CheckCaddyfile, which refuses it.
func (f ConfigFor) withoutNewAddresses(text []byte, added SiteBlocksOfModules) (fitting SiteBlocksOfModules, leftOut error) {
	if len(added) == 0 {
		return added, nil
	}
	alone, err := f.listenAddressesOf(text)
	if err != nil {
		return added, nil
	}
	var failed error
	fits := func(next SiteBlocksOfModules) bool {
		addresses, err := f.listenAddressesOf(next.Behind(text))
		failed = errors.Join(failed, err)
		return err == nil && slices.Equal(alone, addresses)
	}
	if fits(added) || failed != nil {
		return added, nil
	}
	var out []error
	fitting = SiteBlocksOfModules{}
	for _, id := range added.modules() {
		// Halves, because each look adapts the whole Caddyfile and most site blocks fit.
		var take func(blocks []string)
		take = func(blocks []string) {
			part := strings.Join(blocks, "")
			switch next := fitting.With(id, fitting[id]+part); {
			case failed != nil:
			case fits(next):
				fitting = next
			case len(blocks) > 1:
				take(blocks[:len(blocks)/2])
				take(blocks[len(blocks)/2:])
			default:
				hosts, err := hostsOfSiteBlocks(f.Site.Ingress.Caddyfile, part)
				failed = errors.Join(failed, err)
				out = append(out, fmt.Errorf("the module %s added a site block for %s that listens where the Caddyfile does not, and a module opens no address: a start goes on without it, a reload is refused until it is gone or the Caddyfile opens the address (open are %s)",
					id, strings.Join(hosts, ", "), strings.Join(alone, ", ")))
			}
		}
		take(cutSiteBlocks(added[id]))
	}
	if failed != nil {
		return added, nil
	}
	return fitting, errors.Join(out...)
}

// cutSiteBlocks cuts text into its site blocks, each with the comments above it. Joined they
// are text again.
func cutSiteBlocks(text string) []string {
	tokens, err := caddyfile.Tokenize([]byte(text), "")
	if err != nil {
		return []string{text}
	}
	var blocks []string
	lines := strings.SplitAfter(text, "\n")
	depth, from := 0, 0
	for _, token := range tokens {
		switch token.Text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 && token.Line > from {
				blocks = append(blocks, strings.Join(lines[from:token.Line], ""))
				from = token.Line
			}
		}
	}
	rest := strings.Join(lines[from:], "")
	if len(blocks) == 0 {
		return []string{rest}
	}
	blocks[len(blocks)-1] += rest
	return blocks
}

// blameModules names the modules when the Caddyfile text of the operator passes Caddy's adapter
// and only their site blocks behind it make it fail with err.
func (f ConfigFor) blameModules(text []byte, added SiteBlocksOfModules, err error) error {
	if len(added) == 0 {
		return err
	}
	if _, _, alone := adaptCaddyfile(f.Site.Ingress.Caddyfile, text); alone != nil {
		return err
	}
	return fmt.Errorf("with the site blocks of the module %s behind it: %w", strings.Join(added.modules(), ", "), err)
}

// listenAddressesOf are the addresses that Caddy opens for text as the Caddyfile.
func (f ConfigFor) listenAddressesOf(text []byte) ([]string, error) {
	ing, err := f.prepare(text)
	if err != nil {
		return nil, err
	}
	return ListenAddresses(ing.JSON)
}
