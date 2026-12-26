//go:build !release

package internal_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/contract/access"
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands/controltest"
)

func TestLockSpec(t *testing.T) {
	if s := internal.LockSpec(nil, nil, nil, false, ""); s.Scope != access.ScopeSite {
		t.Fatalf("site: %+v", s)
	}
	if s := internal.LockSpec([]string{"/wp-admin/*"}, nil, nil, false, ""); s.Scope != access.ScopePaths {
		t.Fatalf("paths: %+v", s)
	}
	if _, err := internal.ReadPassword(strings.NewReader("kurz\n")); err == nil {
		t.Fatal("short password")
	}
	if pw, err := internal.ReadPassword(strings.NewReader("korrekt-pferd\r\n")); err != nil || pw != "korrekt-pferd" {
		t.Fatalf("password %q %v", pw, err)
	}
}

// FEAT-09: schild lock on, status and off through the running gateway.
func TestLockRunningGateway(t *testing.T) {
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
	var out bytes.Buffer
	set := internal.LockSpec(nil, nil, []string{"198.51.100.0/24"}, false, "")
	set.Password = "korrekt-pferd"
	if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessSet, Website: "default", Access: set}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "default: whole website") || !strings.Contains(out.String(), "needs: password and from addresses 198.51.100.0/24") {
		t.Fatalf("%s", out.String())
	}
	if r := h.Visit("GET", "/", "203.0.113.5", "", ""); r.StatusCode != 503 {
		t.Fatalf("locked: %d", r.StatusCode)
	}
	err = internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessSet, Website: "nope.example", Access: set}, &out)
	if err == nil || !strings.Contains(err.Error(), "unknown website") {
		t.Fatalf("unknown website: %v", err)
	}
	out.Reset()
	if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessRemove, Website: "default"}, &out); err != nil || !strings.Contains(out.String(), "access lock off for default") {
		t.Fatalf("off: %v %s", err, out.String())
	}
	if r := h.Visit("GET", "/", "203.0.113.5", "", ""); r.StatusCode != 200 {
		t.Fatalf("after off: %d", r.StatusCode)
	}
	out.Reset()
	if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessList}, &out); err != nil || !strings.Contains(out.String(), "no access lock in force") {
		t.Fatalf("status: %v %s", err, out.String())
	}
}

// FEAT-16: `schild lock on` and `off` hand the host account over; the
// gateway writes the entry in the transaction of the change.
func TestAuditLockCommands(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data, _ := test_commands.ServeControl(t, h)
	ctx := context.Background()
	var out bytes.Buffer
	set := internal.LockSpec(nil, nil, []string{"198.51.100.0/24"}, false, "")
	set.Password = "korrekt-pferd"

	e := test_commands.NewAuditEntry(t, data, "access_lock.set", "cli:lock on", func() {
		if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessSet, Website: "default", Access: set, HostUser: "deploy"}, &out); err != nil {
			t.Fatal(err)
		}
	})
	if e.Class != "change" || e.Subject.Kind != "website" || e.Website != "default" || e.Field("/scope") != `added null -> "site"` {
		t.Fatalf("lock on: %s", e.Raw)
	}
	// The password changed, and nothing of it is in the entry.
	if e.Field("/password") != "added hidden:secret" || strings.Contains(e.Raw, "korrekt-pferd") || strings.Contains(e.Raw, "argon") {
		t.Fatalf("lock on: the password: %s", e.Raw)
	}
	test_commands.NoAuditEntry(t, data, "lock on an unknown website", func() {
		if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessSet, Website: "nope.example", Access: set, HostUser: "deploy"}, &out); err == nil {
			t.Fatal("unknown website locked")
		}
	})
	test_commands.NoAuditEntry(t, data, "lock status", func() {
		if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessList, HostUser: "deploy"}, &out); err != nil {
			t.Fatal(err)
		}
	})
	e = test_commands.NewAuditEntry(t, data, "access_lock.remove", "cli:lock off", func() {
		if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessRemove, Website: "default", HostUser: "deploy"}, &out); err != nil {
			t.Fatal(err)
		}
	})
	if e.Website != "default" || e.Field("/scope") != `removed "site" -> null` {
		t.Fatalf("lock off: %s", e.Raw)
	}
	test_commands.NoAuditEntry(t, data, "lock off without a lock", func() {
		if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessRemove, Website: "default", HostUser: "deploy"}, &out); err != nil {
			t.Fatal(err)
		}
	})
	// FEAT-09: lock off is the way back in from the host, so it ends a
	// maintenance mode too, and says so in the log.
	h.Login()
	if code, b := h.API("PUT", "/websites/default/maintenance", map[string]any{"on": true}); code != 200 {
		t.Fatalf("maintenance mode on: %d %s", code, b)
	}
	e = test_commands.NewAuditEntry(t, data, "maintenance.set", "cli:lock off", func() {
		if err := internal.LockCall(ctx, data, host_commands.Request{Op: host_commands.OpAccessRemove, Website: "default", HostUser: "deploy"}, &out); err != nil {
			t.Fatal(err)
		}
	})
	if e.Website != "default" || e.Field("/on") != "changed true -> false" {
		t.Fatalf("lock off of a maintenance mode: %s", e.Raw)
	}
}
