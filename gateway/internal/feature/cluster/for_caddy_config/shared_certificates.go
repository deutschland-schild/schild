package for_caddy_config

import (
	"errors"
	"time"
)

// GroupStorage is the storage a group shares its certificates with, the Caddy module
// caddy.storage.<GroupStorage>.
const GroupStorage = "schild_cluster"

// ShareCertificates puts the storage of the group around the folder with the certificates:
// the same files, and the group next to them. The keys of TLS session tickets lie in it too.
func ShareCertificates(config map[string]any) error {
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

// SetGracePeriod bounds how long a stop waits for running requests, by the setting of the
// group. A value of the Caddyfile stays. Outside a group the hot path sets one.
func SetGracePeriod(config map[string]any, grace time.Duration) {
	apps, _ := config["apps"].(map[string]any)
	h, _ := apps["http"].(map[string]any)
	if _, set := h["grace_period"]; h != nil && !set && grace > 0 {
		h["grace_period"] = grace.String()
	}
}
