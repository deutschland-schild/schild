package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/auditlog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// What schild writes into the audit log by itself (contracts/audit.md
// section 2): the configuration it applied (config.apply), an own IP and a
// token that expired (system:expiry), rules it loaded without a call
// (system:hub_update, system:sighup), and its entry into a group
// (system:cluster).

// Sources of config.apply.
const (
	configSourceYAML      = "schild_yaml"
	configSourceCaddyfile = "caddyfile"
	// configDigestKey is the place of the digest of the whole source among
	// the digests of its keys.
	configDigestKey = ""
)

// auditConfigApplied writes config.apply when schild.yaml is another one
// than at the last start of this node: the digest before and after and the
// names of the keys that changed, no values. The names come from a keyed
// digest per key, kept in schild.db; the key of the digests is drawn per
// log, so a digest says nothing outside of it. The Caddyfile has its entry
// when Caddy runs it (auditCaddyConfig).
//
// TODO: the settings that modules have in Caddy's JSON are missing here, so a new
// target of the export leaves no entry.
func (gw *Gateway) auditConfigApplied(ctx context.Context, cfg *config.Site) {
	if err := gw.auditSource(ctx, configSourceYAML, flattenConfig(gw.base), auditlog.Origin{Actor: auditlog.Config()}); err != nil {
		gw.log.Error("audit log: the applied configuration is not recorded", "source", configSourceYAML, "err", err)
	}
}

// auditCaddyConfig writes config.apply when the config Caddy runs is another
// one than at the last start or reload of this node. The digest is of the
// config the Caddyfile gives, with the files it imports: a comment says
// nothing, a changed import does. Without an operation in by it is the start
// (config:caddyfile); a reload hands over its command and the host account
// (FEAT-01).
func (gw *Gateway) auditCaddyConfig(ctx context.Context, cfgJSON []byte, by auditlog.Origin) error {
	if by.Operation == "" {
		by.Actor = auditlog.Config()
	}
	return gw.auditSource(ctx, configSourceCaddyfile, map[string][]byte{"/": cfgJSON}, by)
}

// flattenConfig turns a configuration into its keys, each a JSON pointer,
// with the JSON of its value. A list is one key.
func flattenConfig(m map[string]any) map[string][]byte {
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
	return out
}

// auditSource writes config.apply of one source when it differs from what
// this node recorded last. Without an operation in by it is the source
// itself (config:schild_yaml, config:caddyfile).
func (gw *Gateway) auditSource(ctx context.Context, source string, keys map[string][]byte, by auditlog.Origin) error {
	if gw.Audit == nil {
		return nil
	}
	return gw.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
		keyHex, err := gw.Store.AuditState(ctx, store.AuditConfigKey)
		if err != nil {
			return err
		}
		if keyHex == "" {
			var k [32]byte
			_, _ = rand.Read(k[:])
			keyHex = hex.EncodeToString(k[:])
			if err := gw.Store.SetAuditState(ctx, store.AuditConfigKey, keyHex); err != nil {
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
		old, err := gw.Store.AuditConfig(ctx, source)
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
			if source == configSourceYAML {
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
		}
		operation := by.Operation
		if operation == "" {
			operation = "config:" + source
		}
		rec.Add(auditlog.Entry{Action: "config.apply", Operation: operation, Actor: by.Actor, Subject: source, Before: before, After: after})
		return gw.Store.SetAuditConfig(ctx, source, now)
	})
}

// allowExpired writes allowlist.remove for the own IPs whose time is over,
// in the transaction that removes them (store.Retention.Expired).
func (gw *Gateway) allowExpired(ctx context.Context, gone []store.AllowEntry) error {
	var entries []auditlog.Entry
	for i := range gone {
		entries = append(entries, auditlog.Entry{Action: "allowlist.remove", Operation: "system:expiry", Actor: auditlog.System(),
			Subject: gone[i].ID, Before: gone[i].AuditState()})
	}
	return gw.Audit.Write(ctx, entries...)
}

// auditTokensExpired writes token.expire for every agent token whose time
// is over, once: a token is looked up long after it ended. In a group the
// tokens are shared; the node that sees the end first writes the entry, and
// a node that holds that entry writes none.
func (gw *Gateway) auditTokensExpired(ctx context.Context) {
	if gw.Audit == nil {
		return
	}
	tokens, err := gw.Store.ListAgentTokens(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, t := range tokens {
		if !t.RevokedAt.IsZero() || now.Before(t.Expires) {
			continue
		}
		mark := "token_expired:" + t.ID
		if v, err := gw.Store.AuditState(ctx, mark); err != nil || v != "" {
			continue
		}
		have, _, err := gw.Audit.List(ctx, auditlog.Filter{Action: "token.expire", Subject: "token", SubjectID: t.ID}, "", 1)
		if err != nil {
			continue
		}
		err = gw.Audit.Tx(ctx, func(ctx context.Context, rec *auditlog.Rec) error {
			if len(have) == 0 {
				rec.Add(auditlog.Entry{Action: "token.expire", Operation: "system:expiry", Actor: auditlog.System(), Subject: t.ID, Time: t.Expires,
					Before: map[string]any{"scope": t.Scope, "label": t.Label, "expires": t.Expires.UTC().Format(time.RFC3339)}})
			}
			return gw.Store.SetAuditState(ctx, mark, "1")
		})
		if err != nil {
			gw.log.Warn("audit log: the end of a token is not recorded", "token", t.ID, "err", err)
		}
	}
}
