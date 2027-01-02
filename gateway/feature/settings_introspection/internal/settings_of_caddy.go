package internal

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// notCompared are the parts of a config of Caddy that belong to one gateway: how it is reached
// for commands, and where it keeps its files and logs.
var notCompared = []string{"admin", "storage", "logging"}

// settingsOfCaddy are the sites and the options of Caddy in config, its JSON. Shown is what this
// file names, and every other field ends up in a hidden setting. The settings of schild outside
// of the sites are left out.
func settingsOfCaddy(config []byte) ([]setting, error) {
	var all caddyBlock
	if err := json.Unmarshal(config, &all); err != nil {
		return nil, err
	}
	for _, part := range notCompared {
		delete(all, part)
	}
	c := &caddyLister{seen: map[settingName]int{}}
	apps := all.takeBlock("apps")
	delete(apps, "schild")
	http := apps.takeBlock("http")
	servers := http.takeBlock("servers")
	for _, name := range slices.Sorted(maps.Keys(servers)) {
		if server := servers.takeBlock(name); server != nil {
			c.server(server)
		}
	}
	c.rest(areaCaddy, "", "servers", servers)
	for _, port := range []string{"http_port", "https_port"} {
		c.show(areaCaddy, "", port, http.takeNumber(port))
	}
	c.show(areaCaddy, "", "grace_period", http.takeDuration("grace_period"))
	c.rest(areaCaddy, "", "http", http)
	for _, name := range slices.Sorted(maps.Keys(apps)) {
		c.hideOne(areaCaddy, "", name, apps[name])
	}
	c.rest(areaCaddy, "", "", all)
	return c.listed, nil
}

// target is what a reverse_proxy can have as a target without a credential: a host and a port, a
// socket, or a placeholder.
var target = regexp.MustCompile(`^(?:(?:tcp/|udp/)?(?:\{[^{}\s]*\}|[A-Za-z0-9._\[\]:-])+|unix(?:\+h2c)?//?[A-Za-z0-9._/-]+)$`)

type caddyLister struct {
	seen   map[settingName]int
	listed []setting
}

// name numbers a setting that a place has more than once, such as a second reverse_proxy.
func (c *caddyLister) name(area area, place, path string) settingName {
	name := settingName{Area: area, Place: place, Path: path}.bounded()
	c.seen[name]++
	if n := c.seen[name]; n > 1 {
		name.Path += " (" + strconv.Itoa(n) + ")"
	}
	return name
}

func (c *caddyLister) show(area area, place, path, value string) {
	if value != "" {
		c.listed = append(c.listed, shownSetting(c.name(area, place, path), value, fromCaddyfile))
	}
}

func (c *caddyLister) hideOne(area area, place, path string, value json.RawMessage) {
	c.listed = append(c.listed, hiddenSetting(c.name(area, place, path), value, fromCaddyfile))
}

// rest hides what is left of a block after its known fields were taken out.
func (c *caddyLister) rest(area area, place, path string, left caddyBlock) {
	if len(left) > 0 {
		c.hideOne(area, place, strings.TrimPrefix(path+".*", "."), left.json())
	}
}

func (c *caddyLister) server(server caddyBlock) {
	listen := server.takeWords("listen")
	ports := make([]string, len(listen))
	for i, address := range listen {
		ports[i] = portOf(address)
	}
	place := strings.Join(ports, " ")
	c.show(areaCaddy, place, "listen", strings.Join(listen, " "))
	for _, name := range []string{"read_timeout", "read_header_timeout", "write_timeout", "idle_timeout", "keepalive_interval"} {
		c.show(areaCaddy, place, name, server.takeDuration(name))
	}
	c.show(areaCaddy, place, "max_header_bytes", server.takeNumber("max_header_bytes"))
	if proxies := server.takeBlock("trusted_proxies"); proxies != nil {
		if source := proxies.takeText("source"); source == "static" {
			c.show(areaCaddy, place, "trusted_proxies", strings.Join(proxies.takeWords("ranges"), " "))
		} else {
			c.hideOne(areaCaddy, place, "trusted_proxies source", asJSON(source))
		}
		c.rest(areaCaddy, place, "trusted_proxies", proxies)
	}
	c.routes(server.takeBlocks("routes"), "", "")
	errors := server.takeBlock("errors")
	c.routes(errors.takeBlocks("routes"), "", "handle_errors.")
	c.rest(areaCaddy, place, "errors", errors)
	c.rest(areaCaddy, place, "server", server)
}

// routes lists the handlers of routes. website is the hosts of the route around them, within the
// path of the blocks.
func (c *caddyLister) routes(routes []caddyBlock, website, within string) {
	for _, route := range routes {
		here := website
		var hosts []string
		var others []caddyBlock
		for _, matcher := range route.takeBlocks("match") {
			hosts = append(hosts, matcher.takeWords("host")...)
			if len(matcher) > 0 {
				others = append(others, matcher)
			}
		}
		if len(hosts) > 0 {
			here = strings.Join(hosts, ", ")
		}
		if len(others) > 0 {
			c.hideOne(areaWebsite, here, within+"matcher", asJSON(others))
		}
		// Caddy's adapter makes these two itself.
		delete(route, "terminal")
		delete(route, "group")
		for _, handler := range route.takeBlocks("handle") {
			c.handler(handler, here, within)
		}
		c.rest(areaWebsite, here, within+"route", route)
	}
}

func (c *caddyLister) handler(handler caddyBlock, website, within string) {
	name := handler.takeText("handler")
	path := within + name
	show := func(field, value string) { c.show(areaWebsite, website, path+field, value) }
	switch name {
	case "schild_request_seen": // schild adds it itself, on every gateway
		return
	case "subroute":
		c.routes(handler.takeBlocks("routes"), website, within)
		errors := handler.takeBlock("errors")
		c.routes(errors.takeBlocks("routes"), website, within+"handle_errors.")
		handler.putBack("errors", errors)
	case "schild":
		show(".website", handler.takeText("website"))
		show(".label", handler.takeText("label"))
		waf := handler.takeBlock("waf")
		for _, repository := range []string{"crs", "crowdsec", "local"} {
			show(".waf."+repository, waf.takeText(repository))
		}
		handler.putBack("waf", waf)
	case "reverse_proxy":
		var dials []string
		var others []caddyBlock
		for _, upstream := range handler.takeBlocks("upstreams") {
			if dial := upstream.takeText("dial"); target.MatchString(dial) {
				dials = append(dials, dial)
			} else if dial != "" {
				upstream["dial"] = asJSON(dial)
			}
			if len(upstream) > 0 {
				others = append(others, upstream)
			}
		}
		if len(others) > 0 {
			handler["upstreams"] = asJSON(others)
		}
		show("", strings.Join(dials, " "))
		show(".stream_close_delay", handler.takeDuration("stream_close_delay"))
	case "static_response":
		headers := handler.takeBlock("headers")
		if location := headers.takeWords("Location"); len(location) > 0 {
			path = within + "redir"
			show("", strings.Join(location, " "))
			show(".status", handler.takeNumber("status_code"))
		}
		handler.putBack("headers", headers)
	case "vars":
		if root := handler.takeText("root"); root != "" {
			path = within + "root"
			show("", root)
		}
	case "encode":
		encodings := handler.takeBlock("encodings")
		names := slices.Sorted(maps.Keys(encodings))
		show("", strings.Join(names, " "))
		for encoding := range encodings {
			if options := encodings.takeBlock(encoding); len(options) > 0 {
				encodings[encoding] = options.json()
			}
		}
		handler.putBack("encodings", encodings)
		if prefer := handler.takeWords("prefer"); !slices.Equal(prefer, names) { // else it says nothing new
			show(".prefer", strings.Join(prefer, " "))
		}
	case "file_server":
		show(".root", handler.takeText("root"))
		if len(handler) == 0 {
			show("", "on")
		}
	default:
		c.hideOne(areaWebsite, website, path, handler.json())
		return
	}
	c.rest(areaWebsite, website, path, handler)
}

// portOf names a listener by its port: the host is often that of the one server. A socket has no
// port and keeps its path.
func portOf(address string) string {
	i := strings.LastIndexByte(address, ':')
	if i < 0 || strings.Contains(address[i:], "/") {
		return address
	}
	return address[i:]
}
