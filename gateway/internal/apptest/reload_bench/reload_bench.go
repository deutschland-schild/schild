//go:build !release

// Package reload_bench is a gateway behind Caddy whose Caddyfile a test writes and reloads.
// TEST ONLY.
package reload_bench

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/caddy-dns/hetzner/v2"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// ReloadBench is a gateway in ingress mode whose Caddyfile the test writes.
type ReloadBench struct {
	*apptest.Harness
	T *testing.T
}

// StartReloadBench is newReloadBench with a Caddyfile of the test's own,
// global options included.
func StartReloadBench(t *testing.T, caddyfile string) *ReloadBench {
	t.Helper()
	b := &ReloadBench{Harness: apptest.New(t, apptest.Options{Listeners: true, Caddyfile: caddyfile}), T: t}
	// A reload is refused until the ingress of the start runs, which came a
	// moment after the harness returned on a busy machine. The same file
	// again changes nothing.
	b.WaitFor("the ingress of the start runs", func() bool {
		_, err := b.ReloadFile()
		return err == nil
	})
	return b
}

const ReloadGlobal = "{\n\tauto_https off\n}\n"

func (b *ReloadBench) Write(text string) {
	b.T.Helper()
	_, port, _ := net.SplitHostPort(b.IngressAddr)
	text = strings.NewReplacer("{backend}", strings.TrimPrefix(b.Backend.URL, "http://"), "{port}", port).Replace(text)
	if err := os.WriteFile(filepath.Join(b.Dir, "Caddyfile"), []byte(text), 0o600); err != nil {
		b.T.Fatal(err)
	}
}

// Reloaded is what a reload did.
type Reloaded struct {
	Unchanged bool // the config is the one that ran before
	Websites  int
	Warnings  []string // of the adapter: `schild reload` prints them
}

// ReloadOf is `schild reload` of the gateway h.
func ReloadOf(h *apptest.Harness) (Reloaded, error) {
	before, _, _ := h.Gateway.IngressInForce()
	warnings, err := h.Reload()
	after, _, _ := h.Gateway.IngressInForce()
	return Reloaded{Unchanged: bytes.Equal(before, after), Websites: len(h.Gateway.Websites().Websites), Warnings: warnings}, err
}

func (b *ReloadBench) ReloadFile() (Reloaded, error) { return ReloadOf(b.Harness) }

func (b *ReloadBench) ReloadCaddyfile(text string) (Reloaded, error) {
	b.T.Helper()
	return b.ReloadText(ReloadGlobal + text)
}

// reloadText is reload with a Caddyfile that has its own global options.
func (b *ReloadBench) ReloadText(text string) (Reloaded, error) {
	b.T.Helper()
	b.Write(text)
	return b.ReloadFile()
}

// status is the answer to GET / under host ("" for an answer without a
// site: Caddy writes an empty 200).
func (b *ReloadBench) Body(host string) (int, string) {
	b.T.Helper()
	return apptest.GetHost(b.T, "http://"+b.IngressAddr+"/", host)
}

func (b *ReloadBench) Data() string { return filepath.Dir(apptest.DatabaseOf(b.Gateway).Path()) }
