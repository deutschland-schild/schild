package caddy_config

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/caddyserver/caddy/v2"
)

// Validation of a prepared config: Ingress.Validate provisions everything
// Caddy would provision (`caddy validate`), but must leave no side effects
// behind in the operator's file system. The helpers here replace the log
// writers of the adapted config before Caddy opens them.

// discardLogWriters keeps validation free of side effects: Caddy opens every
// log writer while provisioning a config, and a file writer creates its
// directory and file (a net writer dials). Each writer of the logging
// section (sink and logs) is loaded and provisioned here as Caddy would
// (module, fields, placeholders in the file name) without opening it, then
// replaced in m by the discard writer.
func discardLogWriters(m map[string]any) error {
	logging, _ := m["logging"].(map[string]any)
	if logging == nil {
		return nil
	}
	var holders []map[string]any
	if s, ok := logging["sink"].(map[string]any); ok {
		holders = append(holders, s)
	}
	logs, _ := logging["logs"].(map[string]any)
	names := make([]string, 0, len(logs))
	for n := range logs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if l, ok := logs[n].(map[string]any); ok {
			holders = append(holders, l)
		}
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	for _, h := range holders {
		w, ok := h["writer"].(map[string]any)
		if !ok {
			continue
		}
		output, _ := w["output"].(string)
		fields := map[string]any{}
		for k, v := range w {
			if k != "output" {
				fields[k] = v
			}
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		if _, err := ctx.LoadModuleByID("caddy.logging.writers."+output, raw); err != nil {
			return fmt.Errorf("log writer %q: %w", output, err)
		}
		h["writer"] = map[string]any{"output": "discard"}
	}
	return nil
}

// quietDefaultLog keeps provisioning from printing Caddy's JSON lines in
// the middle of a report: the default log stays on stderr (a move away from
// it would itself be logged) and shows errors only. Runs after
// discardLogWriters, which has checked a writer the Caddyfile names.
func quietDefaultLog(m map[string]any) {
	logging, _ := m["logging"].(map[string]any)
	if logging == nil {
		logging = map[string]any{}
		m["logging"] = logging
	}
	logs, _ := logging["logs"].(map[string]any)
	if logs == nil {
		logs = map[string]any{}
		logging["logs"] = logs
	}
	def, _ := logs["default"].(map[string]any)
	if def == nil {
		def = map[string]any{}
		logs["default"] = def
	}
	delete(def, "writer")
	def["level"] = "ERROR"
}
