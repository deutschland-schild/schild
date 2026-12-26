//go:build !release

package internal_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands/controltest"
)

// The host command syncs rules.d of the running gateway (ADR-0003, ADR-0004), and says
// why when the new set does not build.
func TestRulesSyncRunningGateway(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	controltest.Serve(t, data, h.Gateway.Control)
	dir := filepath.Join(h.Dir, "rules.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "a.conf"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	write(`SecRule REQUEST_URI "@beginsWith /x" "id:1000001,phase:1,deny"` + "\n")
	if err := internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "local rules synced: 1 rules") {
		t.Fatalf("%s", out.String())
	}
	out.Reset()
	if err := internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("%s", out.String())
	}
	write(`SecRule REQUEST_URI "@nosuchoperator x" "id:1000002,deny"` + "\n")
	err = internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out)
	if err == nil || !strings.Contains(err.Error(), "the running rules stay") {
		t.Fatalf("%v", err)
	}
	write(`SecRule REQUEST_URI "@beginsWith /x" "id:942100,phase:1,deny"` + "\n")
	err = internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out)
	if err == nil || !strings.Contains(err.Error(), "range of crs") {
		t.Fatalf("a local rule in the range of crs: %v", err)
	}
	if err := internal.SyncRules(ctx, data, rules.RepoCRS, "deploy", &out); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("crs has no sync: %v", err)
	}
}

func TestRulesSyncNoGateway(t *testing.T) {
	err := internal.SyncRules(context.Background(), apptest.ShortDir(t), rules.RepoLocal, "deploy", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "next start") {
		t.Fatalf("%v", err)
	}
}

// FEAT-02, ADR-0004: schild rules reset crowdsec; with schild running, the host command goes through the control path
// and the image's rules run at once.
func TestCrowdsecResetRunningGateway(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	if err := apptest.DatabaseOf(h.Gateway).Put(context.Background(), crowdsec.StoreKey, []byte(`{"set":{}}`)); err != nil {
		t.Fatal(err)
	}
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	controltest.Serve(t, data, h.Gateway.Control)
	var out bytes.Buffer
	if err := internal.ResetCrowdsec(context.Background(), "test-node", data, "deploy", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "through the running schild") || !strings.Contains(out.String(), "set image") {
		t.Fatalf("%s", out.String())
	}
	if _, err := apptest.DatabaseOf(h.Gateway).Get(context.Background(), crowdsec.StoreKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stored set still there: %v", err)
	}
}

// FEAT-02: with schild stopped, the command drops the row itself.
func TestCrowdsecResetStopped(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	if err := apptest.DatabaseOf(h.Gateway).Put(context.Background(), crowdsec.StoreKey, []byte(`{"set":{}}`)); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := internal.ResetCrowdsec(context.Background(), "test-node", data, "deploy", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "schild is stopped") {
		t.Fatalf("%s", out.String())
	}
	st, err := store.Open(filepath.Join(data, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Get(context.Background(), crowdsec.StoreKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stored set still there: %v", err)
	}
}

// With a gateway that does not answer, nothing changes.
func TestCrowdsecResetRefused(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	if err := apptest.DatabaseOf(h.Gateway).Put(context.Background(), crowdsec.StoreKey, []byte(`{"set":{}}`)); err != nil {
		t.Fatal(err)
	}
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := internal.ResetCrowdsec(context.Background(), "test-node", data, "deploy", &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err %v, want refused", err)
	}
	if _, err := apptest.DatabaseOf(h.Gateway).Get(context.Background(), crowdsec.StoreKey); err != nil {
		t.Fatalf("row gone although refused: %v", err)
	}
}

// FEAT-16: `schild rules sync` and `reset`. What runs is no part of
// schild.db, so the gateway writes the entry before it answers.
func TestAuditRulesCommands(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data, stopControl := test_commands.ServeControl(t, h)
	ctx := context.Background()
	rulesDir := filepath.Join(h.Dir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(rulesDir, "a.conf"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	write(`SecRule REQUEST_URI "@beginsWith /x" "id:1000001,phase:1,deny"` + "\n")
	e := test_commands.NewAuditEntry(t, data, "rule_repository.sync", "cli:rules sync", func() {
		if err := internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out); err != nil {
			t.Fatal(err)
		}
	})
	if e.Class != "change" || e.Subject.Kind != "rule_repository" || e.Subject.ID != "local" || e.Field("/rules_loaded") != "changed 0 -> 1" {
		t.Fatalf("rules sync: %s", e.Raw)
	}
	test_commands.NoAuditEntry(t, data, "a sync that finds nothing new", func() {
		if err := internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out); err != nil {
			t.Fatal(err)
		}
	})
	// Another rule, as many as before: a change, with an entry.
	write(`SecRule REQUEST_URI "@beginsWith /y" "id:1000002,phase:1,deny"` + "\n")
	e = test_commands.NewAuditEntry(t, data, "rule_repository.sync", "cli:rules sync", func() {
		if err := internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out); err != nil {
			t.Fatal(err)
		}
	})
	if len(e.Change.Fields) != 0 {
		t.Fatalf("rules sync with as many rules: %s", e.Raw)
	}
	write(`SecRule REQUEST_URI "@nosuchoperator x" "id:1000003,deny"` + "\n")
	test_commands.NoAuditEntry(t, data, "a sync that does not build", func() {
		if err := internal.SyncRules(ctx, data, rules.RepoLocal, "deploy", &out); err == nil {
			t.Fatal("a broken rule file synced")
		}
	})

	if err := apptest.DatabaseOf(h.Gateway).Put(ctx, crowdsec.StoreKey, []byte(`{"set":{}}`)); err != nil {
		t.Fatal(err)
	}
	e = test_commands.NewAuditEntry(t, data, "rule_repository.reset", "cli:rules reset", func() {
		if err := internal.ResetCrowdsec(ctx, "test-node", data, "deploy", &out); err != nil {
			t.Fatal(err)
		}
	})
	if e.Subject.ID != "crowdsec" {
		t.Fatalf("rules reset through the gateway: %s", e.Raw)
	}

	// Stopped: the command drops the stored set itself, in one transaction
	// with its entry. Without a stored set nothing changes.
	if err := apptest.DatabaseOf(h.Gateway).Put(ctx, crowdsec.StoreKey, []byte(`{"set":{}}`)); err != nil {
		t.Fatal(err)
	}
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	stopControl()
	e = test_commands.NewAuditEntry(t, data, "rule_repository.reset", "cli:rules reset", func() {
		if err := internal.ResetCrowdsec(ctx, "test-node", data, "deploy", &out); err != nil {
			t.Fatal(err)
		}
	})
	if e.Subject.ID != "crowdsec" || e.Field("/set") != `changed "stored" -> "image"` {
		t.Fatalf("rules reset while stopped: %s", e.Raw)
	}
	test_commands.NoAuditEntry(t, data, "reset while stopped without a stored set", func() {
		if err := internal.ResetCrowdsec(ctx, "test-node", data, "deploy", &out); err != nil {
			t.Fatal(err)
		}
	})
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	test_commands.NoAuditEntry(t, data, "refused reset", func() {
		if err := internal.ResetCrowdsec(ctx, "test-node", data, "deploy", &out); err == nil {
			t.Fatal("reset although the gateway holds the lock")
		}
	})
}
