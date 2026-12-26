//go:build !release

package internal_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/netclass"
	"github.com/deutschland-schild/schild/contract/verify"
	"github.com/deutschland-schild/schild/gateway/feature/behaviour/behaviourtest"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal"
	dashboard "github.com/deutschland-schild/schild/gateway/feature/dashboard/internal"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal/dashboard_access"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard/internal/stored_accounts"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands/controltest"
)

// shortDir keeps the control socket path below the unix socket limit (104
// bytes on macOS).
// snapshot is what a reset must not touch.
type snapshot struct {
	events   int
	overlay  string
	blocks   int
	allow    int
	firstEvt string
}

func takeSnapshot(t *testing.T, st *store.Store) snapshot {
	t.Helper()
	ctx := context.Background()
	var s snapshot
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM events WHERE type != ?", events.DashboardAccessReset).Scan(&s.events); err != nil {
		t.Fatal(err)
	}
	_ = st.DB().QueryRow("SELECT id FROM events ORDER BY seq LIMIT 1").Scan(&s.firstEvt)
	ov, _ := st.Get(ctx, "settings_overlay_v1")
	s.overlay = string(ov)
	bs, err := behaviourtest.NewStoredBlocks(st).List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.blocks = len(bs)
	as, _ := st.ListAllow(ctx)
	s.allow = len(as)
	return s
}

// seed logs in (one user, one session) and stores an event, a settings
// overlay and a kept block.
func seed(t *testing.T, h *apptest.Harness) {
	t.Helper()
	h.Login()
	if code, b := h.API("GET", "/overview", nil); code != 200 {
		t.Fatalf("overview before reset: %d %s", code, b)
	}
	h.Visit("GET", "/?q=%27%20OR%201%3D1--", "203.0.113.50", "", "")
	h.Flush()
	ctx := context.Background()
	if err := apptest.DatabaseOf(h.Gateway).Put(ctx, "settings_overlay_v1", []byte(`{"retention":{"events_days":14}}`)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := behaviourtest.NewStoredBlocks(apptest.DatabaseOf(h.Gateway)).Put(ctx, events.ActiveBlock{ClientKey: "203.0.113.51", KeyBits: 32, NetClass: netclass.Unknown, Source: decisions.Behaviour("login_bruteforce"),
		Level: 1, DurationS: 600, Since: now.Format(time.RFC3339), Until: now.Add(10 * time.Minute).Format(time.RFC3339), Incident: decisions.IncidentOfRecord("K7QM-4XWD")}); err != nil {
		t.Fatal(err)
	}
}

// auditEvents returns the stored access reset events, each validated
// against events.schema.json.
func auditEvents(t *testing.T, st *store.Store) []events.AccessReset {
	t.Helper()
	rows, err := st.DB().Query("SELECT body FROM events WHERE type = ? ORDER BY seq", events.DashboardAccessReset)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []events.AccessReset
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if _, err := verify.Document(verify.DocEvent, body, &verify.Context{}); err != nil {
			t.Fatalf("audit event does not match events.schema.json: %v\n%s", err, body)
		}
		var ev struct {
			Data events.AccessReset `json:"data"`
		}
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"password", "hash", "setup_code", "session_id", "token"} {
			if strings.Contains(string(body), bad) {
				t.Fatalf("audit event contains %q: %s", bad, body)
			}
		}
		out = append(out, ev.Data)
	}
	return out
}

// setupRemote sets the first password as a non-local client.
func setupRemote(t *testing.T, h *apptest.Harness, code string) int {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"password": "neues-pferd-batterie", "setup_code": code})
	req, _ := http.NewRequest("POST", h.Dash.URL+"/api/v0/auth/setup", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func firstRun(t *testing.T, h *apptest.Harness) bool {
	t.Helper()
	resp, err := http.Get(h.Dash.URL + "/api/v0/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var s dashboard.Session
	_ = json.NewDecoder(resp.Body).Decode(&s)
	return s.FirstRun
}

// TestResetPasswordRunningGateway: through the control path the running
// gateway ends old sessions at once, needs the new code from a remote
// client exactly once and keeps events, settings and blocks.
func TestResetPasswordRunningGateway(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	seed(t, h)
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	before := takeSnapshot(t, apptest.DatabaseOf(h.Gateway))
	if before.events == 0 || before.blocks != 1 || before.overlay == "" {
		t.Fatalf("seed: %+v", before)
	}
	release, err := host_commands.Lock(data) // as schild run
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	controltest.Serve(t, data, h.Gateway.Control)
	r, err := internal.ResetPassword(context.Background(), "test-node", data, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	if r.Via != dashboard_access.ViaControlPath || r.Users != 1 || r.Sessions < 1 || r.Code == "" {
		t.Fatalf("result %+v", r)
	}
	// Old session invalid at once, first-run setup again.
	if code, _ := h.API("GET", "/overview", nil); code != 401 {
		t.Fatalf("old session after reset: %d", code)
	}
	if !firstRun(t, h) {
		t.Fatal("no first-run setup after reset")
	}
	// Remote setup: no code, the old logged code and a wrong code fail.
	for _, c := range []string{"", h.SetupCode, "AAAA-BBBB-CCCC"} {
		if got := setupRemote(t, h, c); got != 403 {
			t.Fatalf("setup with code %q: %d, want 403", c, got)
		}
	}
	if got := setupRemote(t, h, strings.ToLower(r.Code)); got != 200 {
		t.Fatalf("setup with the new code: %d", got)
	}
	if got := setupRemote(t, h, r.Code); got != 409 {
		t.Fatalf("second setup with the same code: %d, want 409", got)
	}
	if stored_accounts.NewStoredAccounts(apptest.DatabaseOf(h.Gateway)).PendingSetupHash(context.Background()) != nil {
		t.Fatal("pending setup hash kept after setup")
	}
	h.Flush()
	if after := takeSnapshot(t, apptest.DatabaseOf(h.Gateway)); after != before {
		t.Fatalf("reset touched events, settings or blocks:\nbefore %+v\nafter  %+v", before, after)
	}
	as := auditEvents(t, apptest.DatabaseOf(h.Gateway))
	if len(as) != 1 || as[0] != (events.AccessReset{Via: "control_path", UsersRemoved: 1, SessionsEnded: r.Sessions, HostUser: "deploy"}) {
		t.Fatalf("audit %+v", as)
	}
}

// TestResetPasswordStopped: with schild stopped the CLI writes the store
// itself; the code it printed works after the next start (and is not
// replaced by a new logged one).
func TestResetPasswordStopped(t *testing.T) {
	dir := apptest.ShortDir(t)
	h := apptest.New(t, apptest.Options{Dir: dir})
	seed(t, h)
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	before := takeSnapshot(t, apptest.DatabaseOf(h.Gateway))
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUDO_USER", "")
	r, err := internal.ResetPassword(context.Background(), "test-node", data, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Via != dashboard_access.ViaHostCLI || r.Users != 1 || r.Sessions < 1 {
		t.Fatalf("result %+v", r)
	}
	st, err := store.Open(filepath.Join(data, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	after := takeSnapshot(t, st)
	audit := auditEvents(t, st)
	users, _ := stored_accounts.NewStoredAccounts(st).GetUser(context.Background(), "admin")
	st.Close()
	if after != before {
		t.Fatalf("reset touched events, settings or blocks:\nbefore %+v\nafter  %+v", before, after)
	}
	if users != nil {
		t.Fatal("user kept")
	}
	if len(audit) != 1 || audit[0] != (events.AccessReset{Via: "host_cli", UsersRemoved: 1, SessionsEnded: r.Sessions}) {
		t.Fatalf("audit %+v", audit)
	}
	var out bytes.Buffer
	internal.PrintReset(&out, r)
	if strings.Count(out.String(), r.Code) != 1 {
		t.Fatalf("code not printed exactly once:\n%s", out.String())
	}

	h2 := apptest.New(t, apptest.Options{Dir: dir})
	if h2.CurrentSetupCode() != "" {
		t.Fatal("a new setup code was generated (and logged) although a reset code is pending")
	}
	if !firstRun(t, h2) {
		t.Fatal("no first-run setup after reset")
	}
	if got := setupRemote(t, h2, ""); got != 403 {
		t.Fatalf("remote setup without code: %d", got)
	}
	if got := setupRemote(t, h2, r.Code); got != 200 {
		t.Fatalf("setup with the printed code: %d", got)
	}
	if got := setupRemote(t, h2, r.Code); got != 409 {
		t.Fatalf("code used twice: %d", got)
	}
}

// TestResetPasswordRefused: a gateway holds the data directory but its
// control path does not answer: nothing changes.
func TestResetPasswordRefused(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	seed(t, h)
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = internal.ResetPassword(context.Background(), "test-node", data, "deploy")
	if !errors.Is(err, internal.ErrGatewayUnreachable) {
		t.Fatalf("err %v, want refused", err)
	}
	if code, _ := h.API("GET", "/overview", nil); code != 200 {
		t.Fatalf("session ended although refused: %d", code)
	}
	if !stored_accounts.NewStoredAccounts(apptest.DatabaseOf(h.Gateway)).HasUsers(context.Background()) || len(auditEvents(t, apptest.DatabaseOf(h.Gateway))) != 0 {
		t.Fatal("store changed although refused")
	}
}

func TestResetPasswordNoStore(t *testing.T) {
	if _, err := internal.ResetPassword(context.Background(), "n", filepath.Join(apptest.ShortDir(t), "missing"), ""); err == nil || !strings.Contains(err.Error(), "no store") {
		t.Fatalf("err %v", err)
	}
}

// TestSetupCodeCommand: `schild dashboard setup-code` prints the code of
// the first start through the control path, changes nothing, and has no
// code once a password is set or after a reset.
func TestSetupCodeCommand(t *testing.T) {
	h := apptest.New(t, apptest.Options{Dir: apptest.ShortDir(t)})
	data := filepath.Dir(apptest.DatabaseOf(h.Gateway).Path())
	// Not running (no control path): a clear error, nothing created.
	if _, err := internal.SetupCode(context.Background(), data, "deploy"); err == nil || !strings.Contains(err.Error(), "start schild") {
		t.Fatalf("without a control path: %v", err)
	}
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	controltest.Serve(t, data, h.Gateway.Control)

	for range 2 { // asking does not use the code up
		code, err := internal.SetupCode(context.Background(), data, "deploy")
		if err != nil || code == "" || code != h.SetupCode {
			t.Fatalf("setup code %q, %v; want the code of the start log", code, err)
		}
	}
	var out bytes.Buffer
	internal.PrintSetupCode(&out, h.SetupCode, "0.0.0.0:8788", false)
	if !strings.Contains(out.String(), h.SetupCode) || !strings.Contains(out.String(), "http://127.0.0.1:8788") {
		t.Fatalf("output:\n%s", out.String())
	}
	h.Login()
	if _, err := internal.SetupCode(context.Background(), data, "deploy"); err == nil || !strings.Contains(err.Error(), "already set") {
		t.Fatalf("with a password set: %v", err)
	}
	r, err := internal.ResetPassword(context.Background(), "test-node", data, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	// The reset code is shown once and kept as a hash only.
	if code, err := internal.SetupCode(context.Background(), data, "deploy"); err == nil || code != "" || strings.Contains(err.Error(), r.Code) {
		t.Fatalf("after a reset: %q, %v", code, err)
	}
}

// FEAT-16: `schild dashboard reset-password` and `setup-code`. The entry
// never holds the code or its hash.
func TestAuditDashboardCommands(t *testing.T) {
	dir := apptest.ShortDir(t)
	h := apptest.New(t, apptest.Options{Dir: dir})
	data, stopControl := test_commands.ServeControl(t, h)
	ctx := context.Background()

	var code string
	e := test_commands.NewAuditEntry(t, data, "password.setup_code_shown", "cli:dashboard setup-code", func() {
		var err error
		if code, err = internal.SetupCode(ctx, data, "deploy"); err != nil {
			t.Fatal(err)
		}
	})
	if e.Class != "credential" || e.Subject.Kind != "user" || len(e.Change.Fields) != 0 || strings.Contains(e.Raw, code) {
		t.Fatalf("setup-code: %s", e.Raw)
	}
	seed(t, h)
	test_commands.NoAuditEntry(t, data, "setup-code with a password set", func() {
		if _, err := internal.SetupCode(ctx, data, "deploy"); err == nil {
			t.Fatal("a setup code although a password is set")
		}
	})
	var r internal.ResetResult
	e = test_commands.NewAuditEntry(t, data, "password.reset", "cli:dashboard reset-password", func() {
		var err error
		if r, err = internal.ResetPassword(ctx, "test-node", data, "deploy"); err != nil {
			t.Fatal(err)
		}
	})
	if e.Class != "credential" || e.Field("/users") != "removed 1 -> null" || !strings.HasPrefix(e.Field("/sessions"), "removed ") ||
		len(e.Change.Fields) != 2 || strings.Contains(e.Raw, r.Code) {
		t.Fatalf("reset through the gateway: %s", e.Raw)
	}
	// The new code works, so the running gateway took it over.
	if got := setupRemote(t, h, r.Code); got != 200 {
		t.Fatalf("setup with the new code: %d", got)
	}

	// Stopped: the command writes the store and the outbox itself.
	if err := h.Stop(); err != nil {
		t.Fatal(err)
	}
	stopControl()
	e = test_commands.NewAuditEntry(t, data, "password.reset", "cli:dashboard reset-password", func() {
		var err error
		if r, err = internal.ResetPassword(ctx, "test-node", data, "deploy"); err != nil {
			t.Fatal(err)
		}
	})
	if e.Field("/users") != "removed 1 -> null" || strings.Contains(e.Raw, r.Code) {
		t.Fatalf("reset while stopped: %s", e.Raw)
	}
	// A reset of an access without a user replaces the code: an entry too.
	e = test_commands.NewAuditEntry(t, data, "password.reset", "cli:dashboard reset-password", func() {
		if _, err := internal.ResetPassword(ctx, "test-node", data, "deploy"); err != nil {
			t.Fatal(err)
		}
	})
	if e.Field("/users") != "removed 0 -> null" {
		t.Fatalf("reset without a user: %s", e.Raw)
	}
	// A gateway that holds the data directory and does not answer: refused.
	release, err := host_commands.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	test_commands.NoAuditEntry(t, data, "refused reset", func() {
		if _, err := internal.ResetPassword(ctx, "test-node", data, "deploy"); err == nil {
			t.Fatal("reset although the gateway holds the lock")
		}
	})
}
