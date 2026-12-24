package impl

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// GroupStorage is the storage a group shares its certificates with, the Caddy module
// caddy.storage.<GroupStorage>.
const GroupStorage = "schild_cluster"

// ChangeCaddyConfig lets a gateway of a group share its certificates. Behind upstream.url it
// has none: TLS ends in front of it. membership is nil for a gateway that runs alone. The
// factory calls it, because no service exists while a config is made.
func ChangeCaddyConfig(next map[string]any, of modules.CaddyConfigFor, membership *cluster.Membership) error {
	if membership == nil {
		return nil
	}
	setGracePeriod(next, membership.DrainGrace)
	if !of.Site.CaddyIngress() {
		return nil
	}
	return shareCertificates(next)
}

// CheckCaddyConfig refuses in a group a listener that takes a PROXY header from anybody.
func CheckCaddyConfig(next []byte, membership *cluster.Membership) error {
	if membership == nil {
		return nil
	}
	return checkProxyProtocol(next)
}

// shareCertificates puts the storage of the group around the folder with the certificates:
// the same files, and the group next to them. The keys of TLS session tickets lie in it too.
func shareCertificates(config map[string]any) error {
	storage, _ := config["storage"].(map[string]any)
	if storage["module"] != "file_system" {
		return errors.New("caddyfile: cluster.enabled and a storage module of its own in the Caddyfile: in a group schild shares the certificates itself, remove the storage option")
	}
	config["storage"] = map[string]any{"module": GroupStorage, "root": storage["root"]}
	shareTicketKeys(config)
	return nil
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

// setGracePeriod bounds how long a stop waits for running requests, by the setting of the
// group. A value of the Caddyfile stays. Outside a group the hot path sets one.
func setGracePeriod(config map[string]any, grace time.Duration) {
	apps, _ := config["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	if _, set := h["grace_period"]; h != nil && !set && grace > 0 {
		h["grace_period"] = grace.String()
	}
}

// checkProxyProtocol refuses a config that believes the PROXY header of just anybody
// (ADR-0010, G5): a block follows the client address, and a block of the group acts on
// every node.
func checkProxyProtocol(cfgJSON []byte) error {
	var m map[string]any
	if err := json.Unmarshal(cfgJSON, &m); err != nil {
		return fmt.Errorf("caddyfile: adapted config: %w", err)
	}
	if why := proxyProtocolOpen(m); why != "" {
		return errors.New("caddyfile: cluster.enabled and " + why + ". Anyone who reaches this node could then name any address as theirs, and a block of that address would act on every node of the group. Give proxy_protocol an allow list with the addresses of your load balancers, and no fallback_policy use or require")
	}
	return nil
}

// proxyProtocolOpen reports why a proxy_protocol listener wrapper of the
// adapted config believes a PROXY header of a sender the operator did not
// name: it has no allow list, or its fallback policy uses the header of
// senders outside the list (USE, REQUIRE). Empty: no such wrapper.
func proxyProtocolOpen(m map[string]any) string {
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
