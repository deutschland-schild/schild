// Package config is what an operator can set for the group of gateways: the JSON of the
// Caddy module schild.cluster, its defaults and its checks. It imports nothing of the
// group, so the module, the service and the commands can all use it.
//
// The API of this package is unstable: it can change in any release (RFC-0153).
package config

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/contract"
	"github.com/deutschland-schild/schild/gateway/internal/lib/config_defaults"
)

// ClusterConfig makes this gateway one node of a group that shares its state from node
// to node (contracts/cluster.md). Off by default. In the Caddyfile it is the
// block cluster of the global option schild, in Caddy's JSON
//
//	apps.schild.modules.cluster
//
// A change needs a restart: the node joins its group
// once, at the start. Its name there is the node_name of the gateway.
type ClusterConfig struct {
	Enabled bool `json:"enabled" caddyfile:"switch"`
	// Listen is IP:port of the mesh listener.
	Listen string `json:"listen" caddyfile:"argument"`
	// Advertise is IP:port under which the other nodes reach it; empty: Listen.
	Advertise         string `json:"advertise"`
	AllowPublicListen bool   `json:"allow_public_listen"`
	// SecretFile holds the group secret, the same on every node. It admits this node
	// at its start (contract/cluster admit.go).
	SecretFile string `json:"secret_file"`
	// Peers are the mesh addresses of the nodes, where a node that knows no member yet
	// finds the group. The own address may be among them.
	Peers []string `json:"peers"`
	// ShutdownDelay is how long a node that stops answers the balancer 503 and serves on.
	// In the Caddyfile it is Caddy's global option shutdown_delay, which the module takes from
	// there (ChangeCaddyConfig): Caddy itself would also wait at a reload that closes a listener.
	// 0 is the default. A reload changes it.
	ShutdownDelay caddy.Duration `json:"shutdown_delay,omitempty" caddyfile:"-"`
}

const defaultShutdownDelay = caddy.Duration(15 * time.Second)

// Address is what the other nodes dial: Advertise, else Listen.
func (c *ClusterConfig) Address() string {
	if c.Advertise != "" {
		return c.Advertise
	}
	return c.Listen
}

// ChangedKeys are the keys in which c differs from other and that need a restart, sorted, such
// as cluster.listen. Call it after SetDefaults and Check on both: a default that is
// written out is no change, nor is another spelling of a peer.
func (c *ClusterConfig) ChangedKeys(other *ClusterConfig) []string {
	mine, others := c.values(), other.values()
	var keys []string
	for key, value := range mine {
		if !reflect.DeepEqual(value, others[key]) {
			keys = append(keys, "cluster."+key)
		}
	}
	slices.Sort(keys)
	return keys
}

// values are the settings that need a restart, by their key. Through JSON, so that a new field is not forgotten.
func (c *ClusterConfig) values() map[string]any {
	raw, _ := json.Marshal(c) // plain fields only, it cannot fail
	values := map[string]any{}
	_ = json.Unmarshal(raw, &values)
	delete(values, "shutdown_delay")
	return values
}

// SetDefaults fills in what is not set.
func (c *ClusterConfig) SetDefaults() {
	config_defaults.SetIfZero(&c.ShutdownDelay, defaultShutdownDelay)
}

// Check refuses settings that no node can run with. Call it after SetDefaults.
func (c *ClusterConfig) Check() error {
	if err := c.checkLimits(); err != nil {
		return err
	}
	if !c.Enabled {
		return nil
	}
	ap, err := netip.ParseAddrPort(c.Listen)
	if err != nil || ap.Port() == 0 {
		return invalid("listen", "an IP address and a port (IP:port) are required: cluster <ip:port> {")
	}
	if c.SecretFile == "" {
		return contract.Errf(contract.CodeConfig, "cluster needs cluster.secret_file: the group secret lets a node into its group (schild cluster secret makes one)")
	}
	every := ap.Addr().IsUnspecified()
	if every && c.Advertise == "" {
		return contract.Errf(contract.CodeConfig, "cluster.listen %s binds every address: set cluster.advertise, the IP:port under which the other nodes reach this node", c.Listen)
	}
	if !every && !c.AllowPublicListen && !privateAddr(ap.Addr()) {
		return contract.Errf(contract.CodeConfig, "cluster.listen %s is no private, shared (100.64.0.0/10) or loopback address: put the mesh on a private network, or set cluster.allow_public_listen", c.Listen)
	}
	if c.Advertise != "" {
		adv, err := netip.ParseAddrPort(c.Advertise)
		if err != nil || adv.Port() == 0 || adv.Addr().IsUnspecified() {
			return contract.Errf(contract.CodeConfig, "cluster.advertise %q: the IP:port under which the other nodes reach this node", c.Advertise)
		}
		if !c.AllowPublicListen && !privateAddr(adv.Addr()) {
			return contract.Errf(contract.CodeConfig, "cluster.advertise %s is no private, shared (100.64.0.0/10) or loopback address: put the mesh on a private network, or set cluster.allow_public_listen", c.Advertise)
		}
	}
	for i, p := range c.Peers {
		pp, err := netip.ParseAddrPort(p)
		if err != nil || pp.Port() == 0 || pp.Addr().IsUnspecified() {
			return invalid("peers", "%q is no IP:port of another node", p)
		}
		// Written as a member record carries an address, so the two compare
		// (an IPv6 address has more than one spelling).
		c.Peers[i] = pp.String()
	}
	return nil
}

// checkLimits checks each value on its own, also those of a group that is switched off.
func (c *ClusterConfig) checkLimits() error {
	for _, a := range []struct{ key, value string }{{"listen", c.Listen}, {"advertise", c.Advertise}} {
		if a.value != "" && !addressAndPort.MatchString(a.value) {
			return invalid(a.key, "%q is not IP:port", a.value)
		}
	}
	if utf8.RuneCountInString(c.SecretFile) > 4096 {
		return invalid("secret_file", "longer than 4096 characters")
	}
	if len(c.Peers) > 32 {
		return invalid("peers", "more than 32")
	}
	for i, p := range c.Peers {
		if !addressAndPort.MatchString(p) || slices.Contains(c.Peers[:i], p) {
			return invalid("peers", "%q is not IP:port, or twice in the list", p)
		}
	}
	return nil
}

var addressAndPort = regexp.MustCompile(`^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$`)

// sharedAddressSpace is 100.64.0.0/10 (RFC 6598): carrier-grade NAT, and the addresses
// overlay networks hand out (Tailscale, NetBird). The mesh may lie there as on a private
// network.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// privateAddr reports whether the mesh may listen on or be reached at a without
// allow_public_listen.
func privateAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || sharedAddressSpace.Contains(a)
}

func invalid(key, format string, args ...any) error {
	return contract.Errf(contract.CodeConfig, "cluster."+key+": "+format, args...)
}
