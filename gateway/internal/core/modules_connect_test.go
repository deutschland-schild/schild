package core

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

type needsClock struct{}

type clock interface{ Now() string }

func (needsClock) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (needsClock) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (needsClock) Start()                       {}
func (needsClock) Stop()                        {}

func (needsClock) Connect(builtModules modules.BuiltModules) error {
	_, err := builtModules.FindRequired[clock]()
	return err
}

// A build that lacks a required module is refused, and the error says which module needs
// what.
func TestMissingRequiredModuleIsNamed(t *testing.T) {
	set := &moduleSet{ids: []string{"schild.alarm", "schild.hot_path"}, running: modules.BuiltModules{needsClock{}, hotPathStub{}}}
	err := set.connect()
	if err == nil || !strings.Contains(err.Error(), "module schild.alarm: ") || !strings.Contains(err.Error(), "core.clock") {
		t.Fatalf("%v, want an error that names both", err)
	}
}
