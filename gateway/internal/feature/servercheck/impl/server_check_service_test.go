//go:build !release

package impl

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contractconfig "github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/testkeys"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/test_config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/servercheck/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// testCore is what a gateway gives the module, and the database of its storage.
type testCore struct {
	modules.SchildCore
	Store *store.Store
}

// newService is the module of a config after Load.
func newService(t *testing.T, settings config.ServerCheckConfig, core testCore, u *ServerCheckState) *ServerCheckService {
	t.Helper()
	s := NewServerCheckService(settings, core.SchildCore, u)
	if err := test_config.Load(t, s, test_config.Storage(core.Store)); err != nil {
		t.Fatal(err)
	}
	return s
}

// testCore is what the service gets, with an agent in the config and the agent
// listener on a free port.
func newCore(t *testing.T) (testCore, config.ServerCheckConfig) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	b, err := os.ReadFile(exampleConfig)
	if err != nil {
		t.Fatal(err)
	}
	dir, k := t.TempDir(), testkeys.Get("agent-a")
	cfg, err := contractconfig.ParseSite(b)
	if err != nil {
		t.Fatal(err)
	}
	settings := config.ServerCheckConfig{ReportDir: filepath.Join(dir, "reports"),
		Agents: config.AgentsConfig{Enabled: true, Listen: addr, Keys: []config.AgentKey{{KeyID: k.KeyID, PublicKey: k.Public}}}}
	settings.SetDefaults()
	if err := settings.Check(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return testCore{Store: st, SchildCore: modules.SchildCore{DataDir: dir, Log: testLog(), Config: func() *contractconfig.Site { return cfg }}}, settings
}

// TestStopLetsAReportEnd: Stop frees the port at once, ends the loop, and a
// request on its way gets its answer. Its connection still counts for the
// instance that follows, so nobody gets the limits twice.
func TestStopLetsAReportEnd(t *testing.T) {
	core, settings := newCore(t)
	addr := settings.Agents.Listen
	lim := DefaultLimits
	lim.MaxConnsPerPeer = 1
	u := NewServerCheckState(lim)
	old := newService(t, settings, core, u)
	old.Start()
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	c, err := tls.Dial("tcp", addr, tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const body = "junk"
	fmt.Fprintf(c, "POST /v0/agent/enrol HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body[:2])
	time.Sleep(200 * time.Millisecond) // the server has the first part

	next := newService(t, settings, core, u)
	old.Stop()
	next.Start()
	defer next.Stop()
	if next.pin() != old.pin() {
		t.Error("the next instance has another certificate")
	}
	if c2, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, tlsCfg); err == nil {
		_ = c2.Close()
		t.Error("a second connection of the peer is open, the limit is 1 for both instances")
	} else if errors.Is(err, os.ErrDeadlineExceeded) || strings.Contains(err.Error(), "refused") {
		t.Errorf("the next instance does not listen: %v", err)
	}
	if _, err := io.WriteString(c, body[2:]); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, err := io.ReadAll(c); err != nil && len(got) == 0 || !bytes.HasPrefix(got, []byte("HTTP/1.1 400")) {
		t.Fatalf("the request on its way: %v %q", err, got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c3, err := tls.Dial("tcp", addr, tlsCfg)
		if err == nil {
			_ = c3.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the connection that ended still counts: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestAgentsOfTheFileComeWithStart: a config can still be refused after New, so
// New enrols no agent of the config.
func TestAgentsOfTheFileComeWithStart(t *testing.T) {
	core, settings := newCore(t)
	s := newService(t, settings, core, NewServerCheckState(DefaultLimits))
	if as, err := s.Agents(t.Context(), ""); err != nil || len(as) != 0 {
		t.Errorf("agents after New: %+v %v", as, err)
	}
	s.Start()
	defer s.Stop()
	if as, err := s.Agents(t.Context(), ""); err != nil || len(as) != 1 {
		t.Errorf("agents after Start: %+v %v", as, err)
	}
}

// TestLocalCheckOutlivesAReload: a check that runs is not started a second time
// by the instance of the next config.
func TestLocalCheckOutlivesAReload(t *testing.T) {
	core, settings := newCore(t)
	u := NewServerCheckState(DefaultLimits)
	old, next := newService(t, settings, core, u), newService(t, settings, core, u)
	old.checkTriggerFile = filepath.Join(t.TempDir(), "check-request")
	next.checkInProcess = true
	if _, err := old.RequestLocalCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := next.RequestLocalCheck(t.Context()); err != servercheck.ErrCheckRunning {
		t.Fatalf("a second check: %v, want %v", err, servercheck.ErrCheckRunning)
	}
}

// TestCertificateThatCannotBeRead: the certificate the agents pinned is never
// replaced because it could not be read for a moment. The Server section stays
// empty then, and what the group shares can still be read.
func TestCertificateThatCannotBeRead(t *testing.T) {
	core, settings := newCore(t)
	pin := newService(t, settings, core, NewServerCheckState(DefaultLimits)).pin()
	cert := filepath.Join(core.DataDir, "agent-tls", "cert.pem")
	// A directory in its place fails for every user, root included.
	if err := os.Rename(cert, cert+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cert, 0o700); err != nil {
		t.Fatal(err)
	}
	s := newService(t, settings, core, NewServerCheckState(DefaultLimits))
	if s.Available() || pin == "" {
		t.Fatal("the server check runs without its certificate")
	}
	s.Start()
	defer s.Stop()
	if _, err := s.DumpClusterAccepted(context.Background(), "n-"+strings.Repeat("0", 32)); err != nil {
		t.Errorf("the accepted findings: %v", err)
	}
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(cert+".away", cert); err != nil {
		t.Fatal(err)
	}
	if got := newService(t, settings, core, NewServerCheckState(DefaultLimits)).pin(); got != pin {
		t.Errorf("pin %s, want %s", got, pin)
	}
}
