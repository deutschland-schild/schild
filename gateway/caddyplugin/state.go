package caddyplugin

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/gate"
)

// states holds the running state of each data directory. The key is the
// directory alone: a reload with a changed schild.yaml finds the state that
// runs, with its counters, its store and its listeners.
var states = caddy.NewUsagePool()

// startWait bounds how long a request waits for the first start. Caddy may
// open the site listeners before schild runs.
const startWait = 30 * time.Second

// state is the running gateway of one data directory. During a reload two
// configs use it, the old one and the new one.
type state struct {
	log logTarget
	app *app.App // nil until the first start

	gate    atomic.Pointer[gate.Gate]
	started chan struct{} // closed when gate is set
}

// Destruct implements caddy.Destructor: no config uses the state any more.
func (s *state) Destruct() error {
	if s.app != nil {
		s.app.Stop()
	}
	return nil
}

// open checks the schild.yaml at path and takes a hold on the state of its
// data directory. The state itself stays as it is.
func (a *App) open(path string) error {
	inst, err := a.read(path)
	if err != nil {
		return err
	}
	if err := app.ValidateCaddySite(inst.site); err != nil {
		return fmt.Errorf("schild: %s: %w", path, err)
	}
	inst.dataDir = app.DataDir(inst.site, "")
	v, _, err := states.LoadOrNew(inst.dataDir, func() (caddy.Destructor, error) {
		return &state{started: make(chan struct{})}, nil
	})
	if err != nil {
		return err
	}
	// From here on Cleanup gives the hold back.
	a.inst, a.st = inst, v.(*state)
	running := a.st.app
	if running == nil {
		return nil
	}
	if err = ready(running); err == nil {
		a.change, err = running.CheckSite(path, inst.cfg)
	}
	if err != nil {
		return fmt.Errorf("schild: %s: %w", path, err)
	}
	return nil
}

func (a *App) read(path string) (*instance, error) {
	if len(a.Site) > 0 {
		return parseInstance(path, a.Site)
	}
	return loadInstance(path)
}

// Start implements caddy.App. The first config starts the gateway. With a
// gateway that runs there is nothing to do yet: another app of the config may
// still fail to start, and Caddy then keeps the old config (loaded).
func (a *App) Start() error {
	if a.inst == nil || a.st.app != nil {
		return nil // no site behind schild, or a reload
	}
	a.st.log.set(a.log)
	if err := a.st.open(a.inst); err != nil {
		// A request that waits for the gate would hold up the stop of the
		// HTTP app.
		close(a.failed)
		return fmt.Errorf("schild: %s: %w", a.inst.path, err)
	}
	return nil
}

// loaded takes over the settings and the log of the config. Caddy calls it
// when every app of the config has started, before it ends the old config.
type loaded struct{ a *App }

// Handle implements caddyevents.Handler for the event "started".
func (l loaded) Handle(ctx context.Context, _ caddy.Event) error {
	a := l.a
	if a.inst == nil {
		return nil
	}
	a.st.log.set(a.log)
	if a.change == nil {
		return nil // the first start
	}
	return a.change.Apply(ctx)
}

// open starts the gateway of the state.
func (s *state) open(inst *instance) error {
	a, err := app.New(context.Background(), app.Options{
		ConfigPath:  inst.path,
		ConfigBytes: inst.cfg,
		Log:         s.log.logger(),
		BodyTemp:    true,
	})
	if err != nil {
		return err
	}
	if err = a.Start(); err == nil {
		err = ready(a)
	}
	if err != nil {
		a.Stop()
		return err
	}
	s.app = a
	s.gate.Store(a.Gate)
	close(s.started)
	return nil
}

// ready refuses a config whose gate cannot inspect requests.
func ready(a *app.App) error {
	if !a.Gate.Ready() {
		return errors.New("the gate is not ready (no WAF instance loaded); see the log of schild")
	}
	return nil
}

// Stop implements caddy.App. The HTTP app may still serve requests, so the
// state stays until Cleanup.
func (*App) Stop() error { return nil }

// Cleanup implements caddy.CleanerUpper: it gives the hold back, and the last
// one stops the state.
func (a *App) Cleanup() error {
	if a.inst == nil {
		return nil
	}
	dataDir := a.inst.dataDir
	a.inst = nil
	_, err := states.Delete(dataDir)
	return err
}

// gate is the caddymod.GateSource of the config.
func (a *App) gate(ctx context.Context) (*gate.Gate, error) {
	if g := a.st.gate.Load(); g != nil {
		return g, nil
	}
	t := time.NewTimer(startWait)
	defer t.Stop()
	select {
	case <-a.st.started:
		return a.st.gate.Load(), nil
	case <-a.failed:
		return nil, errors.New("schild: the start failed")
	case <-t.C:
		return nil, errors.New("schild: not started in time")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
