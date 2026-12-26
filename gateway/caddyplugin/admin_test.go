package caddyplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
	"github.com/deutschland-schild/schild/gateway/internal/core/host_commands"
)

// adminRequest sends body to the admin API at addr and returns the answer.
func adminRequest(t *testing.T, network, addr, method, body string) (int, string) {
	t.Helper()
	c := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}}}
	host := "127.0.0.1"
	if network == "tcp" {
		host = addr
	}
	req, err := http.NewRequest(method, "http://"+host+host_commands.Route, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// loadWithAdmin loads a config whose admin API listens on listen; with
// schild when path is set.
func loadWithAdmin(t *testing.T, listen, path string) {
	t.Helper()
	cfg := map[string]any{}
	if path != "" {
		if err := json.Unmarshal(siteConfig(t, path, nil), &cfg); err != nil {
			t.Fatal(err)
		}
	}
	cfg["admin"] = map[string]any{"listen": listen, "config": map[string]any{"persist": false}}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, true); err != nil {
		t.Fatal(err)
	}
}

// TestHostCommandsOnTheAdminSocket: a host command reaches the running
// gateway through the admin socket, before and after a reload, and gets 503
// when no schild runs.
func TestHostCommandsOnTheAdminSocket(t *testing.T) {
	site := writeSite(t)
	sock := filepath.Join(socketDir(t), "admin.sock")
	listen := "unix/" + sock + "|0600"
	defer func() { _ = caddy.Stop() }()
	const setupCode = `{"op":"dashboard_setup_code","host_user":"deploy","body":{}}`
	for _, when := range []string{"start", "reload"} {
		loadWithAdmin(t, listen, site.dir)
		code, body := adminRequest(t, "unix", sock, http.MethodPost, setupCode)
		var resp host_commands.Response
		if err := json.Unmarshal([]byte(body), &resp); code != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %v: %s", when, code, err, body)
		}
		if got, want := setupCodeIn(t, resp), setupCodeOf(t, site); want == "" || got != want {
			t.Fatalf("%s: setup code %q (%s), want %q", when, got, resp.Error, want)
		}
	}
	if code, body := adminRequest(t, "unix", sock, http.MethodPost, `{"op":"other"}`); code != http.StatusOK || !bytes.Contains([]byte(body), []byte("unknown operation")) {
		t.Errorf("unknown operation: %d %s", code, body)
	}
	if code, _ := adminRequest(t, "unix", sock, http.MethodPost, "{"); code != http.StatusBadRequest {
		t.Errorf("broken request: %d", code)
	}
	if code, _ := adminRequest(t, "unix", sock, http.MethodGet, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", code)
	}
	loadWithAdmin(t, listen, "")
	if code, _ := adminRequest(t, "unix", sock, http.MethodPost, setupCode); code != http.StatusServiceUnavailable {
		t.Errorf("without schild: %d", code)
	}
}

// TestHostCommandsRefusedOnTCP: with the admin API on a network port, every
// program on the host can call it, so it does not hand out a setup code.
func TestHostCommandsRefusedOnTCP(t *testing.T) {
	site := writeSite(t)
	addr := testport.Free(t)
	defer func() { _ = caddy.Stop() }()
	loadWithAdmin(t, addr, site.dir)
	code, body := adminRequest(t, "tcp", addr, http.MethodPost, `{"op":"dashboard_setup_code","body":{}}`)
	if code != http.StatusForbidden {
		t.Fatalf("%d %s, want 403", code, body)
	}
	if c := setupCodeOf(t, site); c == "" || bytes.Contains([]byte(body), []byte(c)) {
		t.Fatalf("the setup code %q is in the answer: %s", c, body)
	}
}

// setupCodeOf is the code the running gateway hands out, asked without the socket.
func setupCodeOf(t *testing.T, site *testSite) string {
	t.Helper()
	return setupCodeIn(t, sessionOfPool(t, site.dataDir()).Control(t.Context(), host_commands.Request{Op: "dashboard_setup_code", HostUser: "deploy", Body: []byte("{}")}))
}

// setupCodeIn is the code in an answer, "" in a refusal.
func setupCodeIn(t *testing.T, resp host_commands.Response) string {
	t.Helper()
	var answer struct {
		SetupCode string `json:"setup_code"`
	}
	if err := json.Unmarshal(resp.Body, &answer); resp.OK && err != nil {
		t.Fatal(err)
	}
	return answer.SetupCode
}
