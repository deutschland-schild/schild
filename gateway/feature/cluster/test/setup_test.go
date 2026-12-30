//go:build !release

package test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/deutschland-schild/schild/gateway/feature/dashboard/dashboardtest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// A node that starts without logins generates a first-run setup code. Once
// logins arrive from the cluster, that code must be cleared so a later
// reset-password on another node cannot re-enable it. A local reset on the
// node itself must still work.
func TestClusterLoginsClearStartupSetupCode(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	ctx := context.Background()

	codeB := b.H.CurrentSetupCode()
	if codeB == "" {
		t.Fatal("web-2 started without a first-run setup code")
	}

	// Set up the dashboard password on web-1 and wait until web-2 takes the user.
	a.H.Login()
	b.H.WaitFor("web-2 received logins from cluster", func() bool {
		return dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx)
	})

	// Reset dashboard access on web-1; web-2 receives the user removal.
	reset := host_commands.Request{Op: "dashboard_reset_password", HostUser: "operator", Body: []byte("{}")}
	if resp := a.H.Gateway.Control(ctx, reset); !resp.OK {
		t.Fatalf("reset on web-1: %s", resp.Error)
	}
	b.H.WaitFor("web-2 cleared users after reset on web-1", func() bool {
		return !dashboardtest.NewStoredAccounts(apptest.DatabaseOf(b.H.Gateway)).HasUsers(ctx)
	})

	// web-2's old startup setup code must no longer work.
	if resp := b.H.Gateway.Control(ctx, host_commands.Request{Op: "dashboard_setup_code", Body: []byte("{}")}); resp.OK {
		t.Fatalf("web-2 control still returns a first-run setup code: %s", resp.Body)
	}
	code, body := b.H.API("POST", "/auth/setup", map[string]string{
		"password":   "new-password-long-enough",
		"setup_code": codeB,
	})
	if code != 403 {
		t.Fatalf("POST /auth/setup on web-2 with stale startup code: status %d, want 403 (body: %s)", code, body)
	}

	// A local reset on web-2 itself must still work with its fresh reset code.
	resp := b.H.Gateway.Control(ctx, reset)
	if !resp.OK {
		t.Fatalf("reset on web-2: %s", resp.Error)
	}
	var fresh struct {
		SetupCode string `json:"setup_code"`
	}
	if err := json.Unmarshal(resp.Body, &fresh); err != nil {
		t.Fatal(err)
	}
	code, body = b.H.API("POST", "/auth/setup", map[string]string{
		"password":   "local-reset-password-123",
		"setup_code": fresh.SetupCode,
	})
	if code != 200 {
		t.Fatalf("POST /auth/setup on web-2 with local reset code: status %d, want 200 (body: %s)", code, body)
	}
}
