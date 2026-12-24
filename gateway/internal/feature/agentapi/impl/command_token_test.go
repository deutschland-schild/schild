//go:build !release

package impl_test

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/feature/agentapi/impl"
)

func TestTokenCLI(t *testing.T) {
	h := apptest.New(t, apptest.Options{})
	cfg := filepath.Join(h.Dir, "schild.yaml")
	data := apptest.DatabaseOf(h.Gateway).Path()
	data = filepath.Dir(data)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := impl.RunToken(append(args, "-config", cfg, "-data", data), &out, time.Now)
		return out.String(), err
	}
	// FEAT-13, ADR-0007: no flag needed. A token without flags reads only and holds 90 days.
	until := time.Now().UTC().Add(90 * 24 * time.Hour).Format("2006-01-02")
	if out, err := run("add"); err != nil || !strings.Contains(out, "scope agent:read, valid until "+until) {
		t.Errorf("defaults: %v\n%s", err, out)
	}
	if _, err := run("add", "--scope", "agent:read", "--expires", "400d"); err == nil {
		t.Error("400d accepted")
	}
	if _, err := run("add", "--scope", "admin", "--expires", "30d"); err == nil {
		t.Error("unknown scope accepted")
	}
	if _, err := run("add", "--scope", "crowdsec:write", "--expires", "30d", "--label", "x"); err == nil || !strings.Contains(err.Error(), "rules:write") {
		t.Errorf("the old scope crowdsec:write: %v", err)
	}
	if _, err := run("add", "--scope", "rules:approve", "--expires", "30d", "--label", "x"); err == nil {
		t.Error("D89: the scope rules:approve is gone")
	}
	for _, sc := range []string{"rules:write", "blocks:write"} {
		if _, err := run("add", "--scope", sc, "--expires", "30d"); err == nil || !strings.Contains(err.Error(), "--label") {
			t.Errorf("%s without a label: %v", sc, err)
		}
		if _, err := run("add", "--scope", sc, "--expires", "30d", "--label", "   "); err == nil {
			t.Errorf("%s with a blank label accepted", sc)
		}
		if _, err := run("add", "--scope", sc, "--expires", "30d", "--label", "Local agent"); err != nil {
			t.Errorf("%s: %v", sc, err)
		}
	}
	out, err := run("add", "--scope", "agent:read", "--expires", "90d", "--label", "Claude Code Laptop")
	if err != nil {
		t.Fatal(err)
	}
	tok := regexp.MustCompile(`sat1_[A-Za-z0-9_-]{43}`).FindString(out)
	id := regexp.MustCompile(`tok_[0-9a-f]{12}`).FindString(out)
	if tok == "" || id == "" {
		t.Fatalf("add output: %s", out)
	}
	list, _ := run("list")
	if !strings.Contains(list, id) || !strings.Contains(list, "active") || strings.Contains(list, tok) {
		t.Errorf("list: %s", list)
	}
	if _, err := run("revoke", id); err != nil {
		t.Fatal(err)
	}
	if _, err := run("revoke", id); err == nil {
		t.Error("second revoke accepted")
	}
	list, _ = run("list")
	if !strings.Contains(list, "revoked") {
		t.Errorf("list after revoke: %s", list)
	}
	if _, err := run("log"); err != nil {
		t.Errorf("log: %v", err)
	}
}

// FEAT-16: the commands that open the store themselves write their entry in
// the transaction of their change, next to a running gateway and while it
// is stopped; a command that fails leaves none.
func TestAuditTokenCommand(t *testing.T) {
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
			token := func(args ...string) (string, error) {
				var out bytes.Buffer
				err := impl.RunToken(append(args, "-config", cfg, "-data", data), &out, time.Now)
				return out.String(), err
			}

			var shown string
			e := test_commands.NewAuditEntry(t, data, "token.add", "cli:token add", func() {
				var err error
				if shown, err = token("add", "--scope", "rules:write", "--expires", "30d", "--label", "Laptop"); err != nil {
					t.Fatal(err)
				}
			})
			secret := regexp.MustCompile(`sat1_[A-Za-z0-9_-]{43}`).FindString(shown)
			id := regexp.MustCompile(`tok_[0-9a-f]{12}`).FindString(shown)
			if secret == "" || e.Class != "credential" || e.Subject.Kind != "token" || e.Subject.ID != id || e.Website != "" {
				t.Fatalf("token add: %s", e.Raw)
			}
			if e.Field("/scope") != `added null -> "rules:write"` || e.Field("/label") != `added null -> "Laptop"` || !strings.HasPrefix(e.Field("/expires"), `added null -> "20`) {
				t.Fatalf("token add: %s", e.Raw)
			}
			// Neither the token nor its hash, under any name.
			if strings.Contains(e.Raw, secret) || strings.Contains(e.Raw, "sat1_") || strings.Contains(e.Raw, "hash") || len(e.Change.Fields) != 3 {
				t.Fatalf("token add records more than scope, label and expiry: %s", e.Raw)
			}
			test_commands.NoAuditEntry(t, data, "token add with an unknown scope", func() {
				if _, err := token("add", "--scope", "admin"); err == nil {
					t.Fatal("unknown scope accepted")
				}
			})
			test_commands.NoAuditEntry(t, data, "token list and log", func() {
				if _, err := token("list"); err != nil {
					t.Fatal(err)
				}
				if _, err := token("log"); err != nil {
					t.Fatal(err)
				}
			})
			e = test_commands.NewAuditEntry(t, data, "token.revoke", "cli:token revoke", func() {
				if _, err := token("revoke", id); err != nil {
					t.Fatal(err)
				}
			})
			if e.Subject.ID != id || e.Field("/scope") != `removed "rules:write" -> null` || e.Field("/label") != `removed "Laptop" -> null` {
				t.Fatalf("token revoke: %s", e.Raw)
			}
			test_commands.NoAuditEntry(t, data, "second revoke", func() {
				if _, err := token("revoke", id); err == nil {
					t.Fatal("second revoke accepted")
				}
			})
		})
	}
}
