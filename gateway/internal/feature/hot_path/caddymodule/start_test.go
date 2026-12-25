package caddymodule

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/admission/connlimit"
)

// TestListenerWaitsForTheStart: a connection that comes before the gateway is
// accepted after its start, through the limiter; closing the listener ends the
// wait; after a failed start nothing is accepted.
func TestListenerWaitsForTheStart(t *testing.T) {
	listen := func(gw *gateway_of_config.Gateway) net.Listener {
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

	gw := &gateway_of_config.Gateway{Started: make(chan struct{})}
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
	gw.HotPath = impl.NewHotPathService(config.HotPathConfig{}, &impl.HotPathState{Connections: connlimit.New(connlimit.Options{})}, nil)
	close(gw.Started)
	a := <-got
	if a.err != nil {
		t.Fatal(a.err)
	}
	defer func() { _ = a.c.Close() }()
	if _, ok := a.c.(*connlimit.Conn); !ok {
		t.Fatalf("the connection passed the limiter by: %T", a.c)
	}

	ln = listen(&gateway_of_config.Gateway{Started: make(chan struct{})})
	got = accept(ln)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if a := <-got; !errors.Is(a.err, net.ErrClosed) {
		t.Fatalf("after Close: %v", a.err)
	}

	failed := &gateway_of_config.Gateway{Started: make(chan struct{})}
	close(failed.Started)
	if a := <-accept(listen(failed)); !errors.Is(a.err, net.ErrClosed) {
		t.Fatalf("after a failed start: %v", a.err)
	}
}
