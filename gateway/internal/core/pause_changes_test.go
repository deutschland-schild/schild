//go:build !release

package core_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// pausingModule builds itself, unless build says otherwise. It writes down what a reload
// does with it.
type pausingModule struct {
	config string
	build  func() error
	steps  *[]string
}

func (m *pausingModule) step(what string) { *m.steps = append(*m.steps, m.config+" "+what) }

func (m *pausingModule) Build(context.Context, modules.SchildCore) (modules.SchildService, error) {
	m.step("builds")
	if m.build != nil {
		return m, m.build()
	}
	return m, nil
}

func (m *pausingModule) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (m *pausingModule) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (m *pausingModule) Start()                       { m.step("starts") }
func (m *pausingModule) Stop()                        { m.step("stops") }
func (m *pausingModule) PauseChanges()                { m.step("pauses") }
func (m *pausingModule) ResumeChanges()               { m.step("resumes") }

// However a reload ends, the service that ran at its start is paused before the check and
// resumes once, after the last step. Discard comes for every config Caddy has seen, long
// after an applied one: by then the next reload may have paused.
func TestAReloadPausesTheChangesUntilItIsThrough(t *testing.T) {
	const id = "schild.test_pausing"
	apply := func(t *testing.T, change *core.SiteChange) {
		if err := change.Apply(t.Context()); err != nil {
			t.Error(err)
		}
	}
	for name, c := range map[string]struct {
		build func() error                                // of the new config
		load  func(t *testing.T, change *core.SiteChange) // after the check, nil when that has to fail
		want  []string
	}{
		"applied": {load: apply,
			want: []string{"old pauses", "new builds", "new starts", "old stops", "old resumes"}},
		"refused by a module": {build: func() error { return errors.New("no") },
			want: []string{"old pauses", "new builds", "old resumes"}},
		"ended by a panic": {build: func() error { panic("no") },
			want: []string{"old pauses", "new builds", "old resumes"}},
		"refused after the check": {load: func(*testing.T, *core.SiteChange) {},
			want: []string{"old pauses", "new builds", "old resumes"}},
	} {
		t.Run(name, func(t *testing.T) {
			var steps []string
			h := apptest.New(t, apptest.Options{})
			path, text := siteFile(t, h)
			if err := h.Stop(); err != nil {
				t.Fatal(err)
			}
			running := apptest.NeededModules(t)
			running.Factories[id] = &pausingModule{config: "old", steps: &steps}
			gw, err := core.NewGateway(t.Context(), core.Options{ConfigPath: path, Modules: running, NoListeners: true})
			if err != nil {
				t.Fatal(err)
			}
			defer gw.Stop()
			if err := gw.Start(); err != nil {
				t.Fatal(err)
			}
			next := apptest.NeededModules(t)
			next.Factories[id] = &pausingModule{config: "new", build: c.build, steps: &steps}
			steps = nil
			change, err := checkLoad(gw, path, text, next)
			if (err == nil) != (c.load != nil) {
				t.Fatalf("the check: %v", err)
			}
			if err == nil {
				c.load(t, change)
				change.Discard()
				change.Discard()
			}
			if !slices.Equal(steps, c.want) {
				t.Errorf("%q, want %q", steps, c.want)
			}
		})
	}
}

// checkLoad is CheckLoad, with a panic as an error.
func checkLoad(gw *core.Gateway, path, text string, next core.LoadedModules) (change *core.SiteChange, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return gw.CheckLoad(context.Background(), path, []byte(text), nil, false, next)
}
