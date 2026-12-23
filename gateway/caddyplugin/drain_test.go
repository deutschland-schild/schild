//go:build !release

package caddyplugin

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/apptest/testport"
)

// TestSIGTERMDrainsANode: a node of a group that gets SIGTERM answers the
// balancer 503 and serves on for cluster.drain.delay_s, before Caddy closes
// its ports. It needs a process of its own, because Caddy ends it.
func TestSIGTERMDrainsANode(t *testing.T) {
	if path := os.Getenv("SCHILD_TEST_NODE"); path != "" {
		runNode(t, path)
	}
	s := writeIngress(t, "a.example.test")
	secret := filepath.Join(s.dir, "secret")
	s.write(secret, base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n")
	s.modules = map[string]string{"cluster": fmt.Sprintf(`{"enabled": true, "listen": %q, "secret_file": %q, "drain": {"delay_s": 3, "grace_s": 5}}`, testport.Free(t), secret)}
	cfg, err := s.adapt()
	if err != nil {
		t.Fatal(err)
	}
	caddyJSON := filepath.Join(s.dir, "caddy.json")
	s.write(caddyJSON, string(cfg))

	node := exec.Command(os.Args[0], "-test.run=^TestSIGTERMDrainsANode$")
	node.Env = append(os.Environ(), "SCHILD_TEST_NODE="+caddyJSON)
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- node.Wait() }()
	t.Cleanup(func() { _ = node.Process.Kill() })

	// 0: no connection.
	status := func(path string) int {
		req, _ := http.NewRequest("GET", "http://"+s.addr+path, nil)
		req.Host, req.Close = "a.example.test:"+s.port, true
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for deadline := time.Now().Add(60 * time.Second); status("/.schild/readyz") != 200; time.Sleep(50 * time.Millisecond) {
		select {
		case err := <-ended:
			t.Fatalf("the node ended: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the node is not in service: %d", status("/.schild/readyz"))
		}
	}
	if err := node.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if ready, page := status("/.schild/readyz"), status("/"); ready != 503 || page != 200 {
		t.Fatalf("a second after SIGTERM: readiness %d, page %d, want 503 and 200", ready, page)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("exit: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the node does not end")
	}
}

// runNode is `schild run --adapter schild` for the JSON of Caddy at path. It does not return.
func runNode(t *testing.T, path string) {
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := adaptSite(t, path, body)
	if err != nil {
		t.Fatal(err)
	}
	caddy.TrapSignals()
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatal(err)
	}
	select {}
}
