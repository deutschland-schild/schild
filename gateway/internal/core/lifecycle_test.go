package core

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
)

type stubComponent struct {
	name      string
	started   atomic.Bool
	applied   *[]string
	cleaned   *[]string
	applyErr  error
	cleanErr  error
	stopAfter chan struct{}
}

func (s *stubComponent) Name() string { return s.name }
func (s *stubComponent) Run(ctx context.Context) {
	s.started.Store(true)
	if s.stopAfter != nil {
		close(s.stopAfter)
	}
	<-ctx.Done()
}
func (s *stubComponent) Apply(_ context.Context, _ *config.Site) error {
	if s.applied != nil {
		*s.applied = append(*s.applied, s.name)
	}
	return s.applyErr
}
func (s *stubComponent) Cleanup() error {
	if s.cleaned != nil {
		*s.cleaned = append(*s.cleaned, s.name)
	}
	return s.cleanErr
}

func TestComponentLifecycleOrder(t *testing.T) {
	gw := &Gateway{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var applied, cleaned []string
	started1 := make(chan struct{})
	started2 := make(chan struct{})

	c1 := &stubComponent{name: "first", applied: &applied, cleaned: &cleaned, stopAfter: started1}
	c2 := &stubComponent{name: "second", applied: &applied, cleaned: &cleaned, stopAfter: started2}
	gw.registerComponent(c1)
	gw.registerComponent(c2)

	ctx, cancel := context.WithCancel(context.Background())
	gw.startComponents(ctx)

	select {
	case <-started1:
	case <-time.After(2 * time.Second):
		t.Fatal("first component did not start")
	}
	select {
	case <-started2:
	case <-time.After(2 * time.Second):
		t.Fatal("second component did not start")
	}

	if err := gw.applyComponents(ctx, &config.Site{}); err != nil {
		t.Fatalf("applyComponents: %v", err)
	}
	if !slices.Equal(applied, []string{"first", "second"}) {
		t.Fatalf("apply order: want [first second], got %v", applied)
	}

	cancel()
	if gw.loops.Wait(2*time.Second) != nil {
		t.Fatal("component loops did not stop after cancel")
	}

	gw.cleanupComponents()
	if !slices.Equal(cleaned, []string{"second", "first"}) {
		t.Fatalf("cleanup order: want reverse [second first], got %v", cleaned)
	}
}

func TestApplyComponentsStopsOnError(t *testing.T) {
	gw := &Gateway{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var applied []string
	wantErr := errors.New("boom")

	gw.registerComponent(&stubComponent{name: "a", applied: &applied, applyErr: wantErr})
	gw.registerComponent(&stubComponent{name: "b", applied: &applied})

	err := gw.applyComponents(context.Background(), &config.Site{})
	if !errors.Is(err, wantErr) {
		t.Fatalf("want %v, got %v", wantErr, err)
	}
	if !slices.Equal(applied, []string{"a"}) {
		t.Fatalf("expected apply to stop after error, got %v", applied)
	}
}
