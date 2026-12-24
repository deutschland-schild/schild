package caddymodule

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

type stubGroup struct {
	changed, now, locked, unlocked []string
}

func (s *stubGroup) Changed(key string)                       { s.changed = append(s.changed, key) }
func (s *stubGroup) ChangedNow(_ context.Context, key string) { s.now = append(s.now, key) }
func (s *stubGroup) Lock(_ context.Context, name string) error {
	s.locked = append(s.locked, name)
	return nil
}
func (s *stubGroup) Unlock(_ context.Context, name string) { s.unlocked = append(s.unlocked, name) }

func TestClusterStorageWritesTheFileFirstAndTellsTheGroup(t *testing.T) {
	ctx := context.Background()
	st := &ClusterStorage{Root: t.TempDir()}
	if err := st.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	// Without a group it is the file storage.
	if err := st.Store(ctx, "certificates/ca/shop.example/shop.example.crt", []byte("c")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(st.Root, "certificates", "ca", "shop.example", "shop.example.crt")); err != nil || string(b) != "c" {
		t.Fatalf("file: %q, %v", b, err)
	}
	g := &stubGroup{}
	started := make(chan struct{})
	close(started)
	st.gateway = &gateway_of_config.Gateway{Started: started, Group: g}
	if err := st.Store(ctx, "certificates/ca/shop.example/shop.example.key", []byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := st.Store(ctx, "acme/ca.example-directory/challenge_tokens/shop.example.json", []byte("t")); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, "acme/ca.example-directory/challenge_tokens/shop.example.json"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.changed, " "); got != "certificates/ca/shop.example/shop.example.key acme/ca.example-directory/challenge_tokens/shop.example.json" {
		t.Errorf("told the group: %q", got)
	}
	if got := strings.Join(g.now, " "); got != "acme/ca.example-directory/challenge_tokens/shop.example.json" {
		t.Errorf("a challenge token has to reach the group before Store returns: %q", got)
	}
	if b, err := st.Load(ctx, "certificates/ca/shop.example/shop.example.key"); err != nil || string(b) != "k" {
		t.Errorf("load: %q, %v", b, err)
	}
	if err := st.Lock(ctx, "issue_cert_shop.example"); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(ctx, "issue_cert_shop.example"); err != nil {
		t.Fatal(err)
	}
	if len(g.locked) != 1 || len(g.unlocked) != 1 {
		t.Errorf("the group's lock: %v, %v", g.locked, g.unlocked)
	}
}

// TestOrderWaitsForTheStart: the lock of an order waits for the group of the
// gateway. The locks Caddy takes while it provisions a config do not.
func TestOrderWaitsForTheStart(t *testing.T) {
	gw := &gateway_of_config.Gateway{Started: make(chan struct{})}
	st := &ClusterStorage{Root: t.TempDir()}
	if err := st.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	st.gateway = gw
	if err := st.Lock(t.Context(), "stek_check"); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(t.Context(), "stek_check"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := st.Lock(short, "issue_cert_shop.example"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("an order did not wait: %v", err)
	}
	g := &stubGroup{}
	gw.Group = g
	close(gw.Started)
	if err := st.Lock(t.Context(), "issue_cert_shop.example"); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(t.Context(), "issue_cert_shop.example"); err != nil {
		t.Fatal(err)
	}
	if len(g.locked) != 1 || len(g.unlocked) != 1 {
		t.Errorf("the group's lock: %v, %v", g.locked, g.unlocked)
	}
}
