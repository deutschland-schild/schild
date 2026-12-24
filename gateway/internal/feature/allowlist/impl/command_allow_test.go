//go:build !release

package impl_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// TestAllowRmHonoursConfig: flags after
// the ID of `schild allow rm ID` count; -config was ignored there and
// /etc/schild/schild.yaml opened instead.
func TestAllowRmHonoursConfig(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	cfg := filepath.Join(h.Dir, "schild.yaml")
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	if err := impl.AllowCommand.Run([]string{"203.0.113.7", "-ttl", "24h", "-config", cfg, "-data", data}); err != nil {
		t.Fatal(err)
	}
	list := func() []store.AllowEntry {
		st, err := store.Open(filepath.Join(data, "schild.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		es, err := st.ListAllow(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return es
	}
	var id string
	for _, e := range list() {
		if e.IP == "203.0.113.7" {
			id = e.ID
		}
	}
	if id == "" {
		t.Fatal("entry not stored")
	}
	if err := impl.AllowCommand.Run([]string{"rm", id, "-config", cfg, "-data", data}); err != nil {
		t.Fatal(err)
	}
	for _, e := range list() {
		if e.ID == id {
			t.Fatal("entry still there after allow rm ID -config FILE")
		}
	}
}

func TestSSHClientIP(t *testing.T) {
	env := map[string]string{"SSH_CONNECTION": "203.0.113.7 51234 192.0.2.1 22"}
	if ip, err := impl.SSHClientIP(func(k string) string { return env[k] }); err != nil || ip != "203.0.113.7" {
		t.Fatalf("%q %v", ip, err)
	}
	env = map[string]string{"SSH_CLIENT": "2001:db8::7 51234 22"}
	if ip, err := impl.SSHClientIP(func(k string) string { return env[k] }); err != nil || ip != "2001:db8::7" {
		t.Fatalf("%q %v", ip, err)
	}
	if _, err := impl.SSHClientIP(func(string) string { return "" }); err == nil {
		t.Fatal("no session accepted")
	}
}

// FEAT-16: the commands that open the store themselves write their entry in
// the transaction of their change, next to a running gateway and while it
// is stopped; a command that fails leaves none.
func TestAuditAllowCommand(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		name := "running"
		if stopped {
			name = "stopped"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("SUDO_USER", "deploy")
			h := apptest.New(t, apptest.Options{})
			cfg := filepath.Join(h.Dir, "schild.yaml")
			data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
			if stopped {
				if err := h.Stop(); err != nil {
					t.Fatal(err)
				}
			}
			e := test_commands.NewAuditEntry(t, data, "allowlist.add", "cli:allow", func() {
				if err := impl.AllowCommand.Run([]string{"203.0.113.7", "-ttl", "24h", "-label", "Office", "-config", cfg, "-data", data}); err != nil {
					t.Fatal(err)
				}
			})
			allowID := e.Subject.ID
			if e.Class != "change" || e.Subject.Kind != "allowlist_entry" || !strings.HasPrefix(allowID, "al_") ||
				e.Field("/ip") != `added null -> "203.0.113.7"` || e.Field("/label") != `added null -> "Office"` || e.Field("/level") != `added null -> "no_block"` {
				t.Fatalf("allow: %s", e.Raw)
			}
			test_commands.NoAuditEntry(t, data, "allow list", func() {
				if err := impl.AllowCommand.Run([]string{"list", "-config", cfg, "-data", data}); err != nil {
					t.Fatal(err)
				}
			})
			test_commands.NoAuditEntry(t, data, "allow rm of an unknown id", func() {
				if err := impl.AllowCommand.Run([]string{"rm", "al_nope", "-config", cfg, "-data", data}); err == nil {
					t.Fatal("unknown id removed")
				}
			})
			e = test_commands.NewAuditEntry(t, data, "allowlist.remove", "cli:allow rm", func() {
				if err := impl.AllowCommand.Run([]string{"rm", allowID, "-config", cfg, "-data", data}); err != nil {
					t.Fatal(err)
				}
			})
			if e.Subject.ID != allowID || e.Field("/ip") != `removed "203.0.113.7" -> null` {
				t.Fatalf("allow rm: %s", e.Raw)
			}
		})
	}
}
