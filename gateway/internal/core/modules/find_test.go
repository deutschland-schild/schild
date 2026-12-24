package modules

import (
	"strings"
	"testing"
)

type plain struct{}

func (plain) StartSlot() StartSlot { return StartSlotFeatures }
func (plain) StopSlot() StopSlot   { return StopSlotFeatures }
func (plain) Start()               {}
func (plain) Stop()                {}

type named struct {
	plain
	name string
}

func (n named) Name() string { return n.name }

type hasName interface{ Name() string }

type noName struct{}

func (noName) Name() string { return "absent" }

func TestFindAll(t *testing.T) {
	var running BuiltModules
	if all := running.FindAll[hasName](); len(all) != 0 {
		t.Fatalf("found %v in a gateway without modules", all)
	}
	running = []SchildService{plain{}, named{name: "a"}, named{name: "b"}}
	if all := running.FindAll[hasName](); len(all) != 2 || all[0].Name() != "a" || all[1].Name() != "b" {
		t.Fatalf("FindAll: %v", all)
	}
}

func TestFindRequired(t *testing.T) {
	for _, running := range []BuiltModules{nil, {plain{}}} {
		if _, err := running.FindRequired[hasName](); err == nil || !strings.Contains(err.Error(), "modules.hasName") {
			t.Fatalf("without one: %v, want an error that names what is missing", err)
		}
	}
	if one, err := (BuiltModules{plain{}, named{name: "a"}}).FindRequired[hasName](); err != nil || one.Name() != "a" {
		t.Fatalf("with one: %v %v", one, err)
	}
	_, err := BuiltModules{plain{}, named{name: "a"}, named{name: "b"}}.FindRequired[hasName]()
	wantTwoRefused(t, err)
}

func TestFindOrAbsent(t *testing.T) {
	for _, running := range []BuiltModules{nil, {plain{}}} {
		if one, err := running.FindOrAbsent[hasName](noName{}); err != nil || one != (noName{}) {
			t.Fatalf("without one: %v %v, want the value for absent", one, err)
		}
	}
	if one, err := (BuiltModules{plain{}, named{name: "a"}}).FindOrAbsent[hasName](noName{}); err != nil || one.Name() != "a" {
		t.Fatalf("with one: %v %v", one, err)
	}
	one, err := BuiltModules{plain{}, named{name: "a"}, named{name: "b"}}.FindOrAbsent[hasName](noName{})
	wantTwoRefused(t, err)
	if one != (noName{}) {
		t.Fatalf("with two of them: %v, want the value for absent", one)
	}
}

// wantTwoRefused: the error says that there are two, of what, and which.
func wantTwoRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "2 modules") || !strings.Contains(err.Error(), "modules.hasName") || !strings.Contains(err.Error(), "modules.named, modules.named") {
		t.Fatalf("with two of them: %v", err)
	}
}
