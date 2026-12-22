package caddymodule

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/limits/connlimit"
)

// TestListenerWaitsForTheStart: a connection that comes before the gateway is
// accepted after its start, through the limiter; closing the listener ends the
// wait; after a failed start nothing is accepted.
func TestListenerWaitsForTheStart(t *testing.T) {
	listen := func(gw *Gateway) net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		w := &ConnWrapper{gateway: gw}
		out := w.WrapListener(ln)
		t.Cleanup(func() { _ = out.Close() })
		return out
	}
	type accepted struct {
		c   net.Conn
		err error
	}
	accept := func(ln net.Listener) chan accepted {
		got := make(chan accepted, 1)
		go func() {
			c, err := ln.Accept()
			got <- accepted{c, err}
		}()
		return got
	}

	gw := &Gateway{Started: make(chan struct{})}
	ln := listen(gw)
	got := accept(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	select {
	case a := <-got:
		t.Fatalf("accepted before the start: %v, %v", a.c, a.err)
	case <-time.After(50 * time.Millisecond):
	}
	gw.Conns = connlimit.New(connlimit.Options{})
	close(gw.Started)
	a := <-got
	if a.err != nil {
		t.Fatal(a.err)
	}
	defer func() { _ = a.c.Close() }()
	if _, ok := a.c.(*connlimit.Conn); !ok {
		t.Fatalf("the connection passed the limiter by: %T", a.c)
	}

	ln = listen(&Gateway{Started: make(chan struct{})})
	got = accept(ln)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if a := <-got; !errors.Is(a.err, net.ErrClosed) {
		t.Fatalf("after Close: %v", a.err)
	}

	failed := &Gateway{Started: make(chan struct{})}
	close(failed.Started)
	if a := <-accept(listen(failed)); !errors.Is(a.err, net.ErrClosed) {
		t.Fatalf("after a failed start: %v", a.err)
	}
}

// TestOrderWaitsForTheStart: the lock of an order waits for the group of the
// gateway. The locks Caddy takes while it provisions a config do not.
func TestOrderWaitsForTheStart(t *testing.T) {
	gw := &Gateway{Started: make(chan struct{})}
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
