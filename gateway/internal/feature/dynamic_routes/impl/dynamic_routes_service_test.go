package impl

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// fakeCaddy is a Caddyfile whose load ends a config, as a reload does.
type fakeCaddy struct {
	text string
	end  func()
}

func (c *fakeCaddy) Additional() (string, bool) { return c.text, true }

func (c *fakeCaddy) LoadAdditional(text string) (bool, error) {
	c.end()
	c.text = text
	return false, nil
}

func startService(t *testing.T) (*DynamicRoutesService, *fakeCaddy) {
	t.Helper()
	caddy := &fakeCaddy{end: func() {}}
	cfg := &config.Site{}
	cfg.Ingress.Caddyfile = "Caddyfile"
	s := NewDynamicRoutesService(NewDynamicRoutesState(modules.SchildCore{DataDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Caddyfile: caddy,
		Services: func() []modules.SchildService { return nil }, Config: func() *config.Site { return cfg }, Loop: loop}))
	return s, caddy
}

// loop is modules.SchildCore.Loop.
func loop(_ string, f func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		f(ctx)
	}()
	return func() {
		cancel()
		<-ended
	}
}

// ends fails when done is not closed soon: Stop and a load wait for each other.
func ends(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s does not end", what)
	}
}

// A load ends the config of the module that makes it: Stop is called in the
// middle of the load, and returns. So it is for a call and for the look.
func TestStopDuringALoadOfItsOwn(t *testing.T) {
	t.Run("call", func(t *testing.T) {
		s, caddy := startService(t)
		s.Start()
		caddy.end = s.Stop
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := s.PutRoute(context.Background(), testRoute("shop", "http://127.0.0.1:1")); err != nil {
				t.Error(err)
			}
		}()
		ends(t, "the call", done)
		if _, held, err := s.GetRoute("shop"); !held || err != nil {
			t.Fatalf("held %v, %v", held, err)
		}
	})
	t.Run("look", func(t *testing.T) {
		s, caddy := startService(t)
		caddy.text = "# other routes run\n"
		started, stopped := make(chan struct{}), make(chan struct{})
		caddy.end = func() {
			<-started // Caddy ends no config that still starts
			s.Stop()
			close(stopped)
		}
		s.Start()
		close(started)
		ends(t, "the load of the look", stopped)
	})
}

// Stop ends the look: nothing touches the files of a gateway that is gone.
func TestStopEndsTheLook(t *testing.T) {
	s, _ := startService(t)
	s.Stop() // a config that was refused is stopped without a start
	s.Start()
	s.Stop()
	s.viewLock.Lock()
	s.loaded = false
	s.viewLock.Unlock()
	time.Sleep(routesLookEvery + routesLookEvery/2)
	s.viewLock.Lock()
	defer s.viewLock.Unlock()
	if s.loaded {
		t.Fatal("a look ran after Stop")
	}
}
