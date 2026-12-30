package internal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log/internal/outbox_rows"
)

// configDigestKey is the place of the digest of the whole source among
// the digests of its keys.
const configDigestKey = ""

// sourceCaddyfile is the subject of config.apply.
const sourceCaddyfile = "caddyfile"

// sitesKey is the place of the digest of the sites among the digests of the keys. No setting of
// schild has it, they are lowercase words.
const sitesKey = "/caddy"

// RecordAppliedConfig writes config.apply when the config is another one than at the last start
// or reload of this node: the digest before and after, and the names of the settings that
// changed, no values. The names come from a keyed digest per key, kept in schild.db; the key of
// the digests is drawn per log, so a digest says nothing outside of it. The sites have one digest
// together: a comment in the Caddyfile changes nothing, a changed import does.
func (l *Log) RecordAppliedConfig(ctx context.Context, applied modules.AppliedConfig) error {
	var config map[string]json.RawMessage
	if err := json.Unmarshal(applied.Content, &config); err != nil {
		return err
	}
	var apps map[string]json.RawMessage
	if err := json.Unmarshal(config["apps"], &apps); err != nil {
		return err
	}
	keys, err := flattenConfig(apps["schild"])
	if err != nil {
		return err
	}
	delete(apps, "schild")
	if config["apps"], err = json.Marshal(apps); err != nil {
		return err
	}
	if keys[sitesKey], err = json.Marshal(config); err != nil {
		return err
	}
	return l.recordSource(ctx, sourceCaddyfile, keys)
}

// flattenConfig turns a configuration into its keys, each a JSON pointer,
// with the JSON of its value. A list is one key.
func flattenConfig(content []byte) (map[string][]byte, error) {
	// A number keeps the text it has in content.
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	var m map[string]any
	if err := decoder.Decode(&m); err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	var walk func(v any, ptr string)
	walk = func(v any, ptr string) {
		if obj, ok := v.(map[string]any); ok {
			for k, x := range obj {
				walk(x, ptr+"/"+strings.NewReplacer("~", "~0", "/", "~1").Replace(k))
			}
			return
		}
		raw, _ := json.Marshal(v)
		out[ptr] = raw
	}
	walk(m, "")
	return out, nil
}

// recordSource writes config.apply of one source when it differs from what
// this node recorded last. The operation is the source itself (config:caddyfile).
func (l *Log) recordSource(ctx context.Context, source string, keys map[string][]byte) error {
	return l.Tx(ctx, func(ctx context.Context, rec *audit_log.Rec) error {
		keyHex, err := outbox_rows.State(ctx, l.Store, outbox_rows.ConfigDigestsKey)
		if err != nil {
			return err
		}
		if keyHex == "" {
			var k [32]byte
			_, _ = rand.Read(k[:])
			keyHex = hex.EncodeToString(k[:])
			if err := outbox_rows.SetState(ctx, l.Store, outbox_rows.ConfigDigestsKey, keyHex); err != nil {
				return err
			}
		}
		key, _ := hex.DecodeString(keyHex)
		digest := func(parts ...[]byte) string {
			h := hmac.New(sha256.New, key)
			for _, p := range parts {
				h.Write(p)
				h.Write([]byte{0})
			}
			return hex.EncodeToString(h.Sum(nil))[:32]
		}
		now := map[string]string{}
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, k)
		}
		sort.Strings(names)
		var all [][]byte
		for _, k := range names {
			now[k] = digest([]byte(k), keys[k])
			all = append(all, []byte(k), keys[k])
		}
		now[configDigestKey] = digest(all...)
		old, err := outbox_rows.ConfigDigests(ctx, l.Store, source)
		if err != nil {
			return err
		}
		if old[configDigestKey] == now[configDigestKey] {
			return nil
		}
		// The names of the keys that changed stand in the entry as fields
		// without a value: the action lists /digest alone.
		before, after := map[string]any{}, map[string]any{"digest": now[configDigestKey]}
		if len(old) > 0 {
			before["digest"] = old[configDigestKey]
			put := func(m map[string]any, ptr, v string) {
				parts := strings.Split(strings.TrimPrefix(ptr, "/"), "/")
				for _, p := range parts[:len(parts)-1] {
					next, _ := m[p].(map[string]any)
					if next == nil {
						next = map[string]any{}
						m[p] = next
					}
					m = next
				}
				m[parts[len(parts)-1]] = v
			}
			for k, d := range now {
				if k != configDigestKey && old[k] != d {
					put(map[string]any(after), "keys"+k, d)
				}
			}
			for k, d := range old {
				if k == configDigestKey {
					continue
				}
				if _, still := now[k]; !still {
					put(map[string]any(before), "keys"+k, d)
				} else if now[k] != d {
					put(map[string]any(before), "keys"+k, d)
				}
			}
		}
		rec.Add(audit_log.AuditEntry{Action: "config.apply", Operation: "config:" + source, Actor: audit_log.Config(), Subject: source, Before: before, After: after})
		return outbox_rows.SetConfigDigests(ctx, l.Store, source, now)
	})
}
