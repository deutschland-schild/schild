package for_caddy_config

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// CheckProxyProtocol refuses a config that believes the PROXY header of just anybody
// (ADR-0010, G5): a block follows the client address, and a block of the group acts on
// every node.
func CheckProxyProtocol(cfgJSON []byte) error {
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
