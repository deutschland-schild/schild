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

func TestAll(t *testing.T) {
	var running Others
	if all := All[hasName](running); len(all) != 0 {
		t.Fatalf("found %v in a gateway without modules", all)
	}
	running = []SchildService{plain{}, named{name: "a"}, named{name: "b"}}
	if all := All[hasName](running); len(all) != 2 || all[0].Name() != "a" || all[1].Name() != "b" {
		t.Fatalf("All: %v", all)
	}
}

func TestFindRequired(t *testing.T) {
	for _, running := range []Others{nil, {plain{}}} {
		if _, err := FindRequired[hasName](running); err == nil || !strings.Contains(err.Error(), "modules.hasName") {
			t.Fatalf("without one: %v, want an error that names what is missing", err)
		}
	}
	if one, err := FindRequired[hasName](Others{plain{}, named{name: "a"}}); err != nil || one.Name() != "a" {
		t.Fatalf("with one: %v %v", one, err)
	}
	_, err := FindRequired[hasName](Others{plain{}, named{name: "a"}, named{name: "b"}})
	wantTwoRefused(t, err)
}

func TestFindOrAbsent(t *testing.T) {
	for _, running := range []Others{nil, {plain{}}} {
		if one, err := FindOrAbsent[hasName](running, noName{}); err != nil || one != (noName{}) {
			t.Fatalf("without one: %v %v, want the value for absent", one, err)
		}
	}
	if one, err := FindOrAbsent[hasName](Others{plain{}, named{name: "a"}}, noName{}); err != nil || one.Name() != "a" {
		t.Fatalf("with one: %v %v", one, err)
	}
	one, err := FindOrAbsent[hasName](Others{plain{}, named{name: "a"}, named{name: "b"}}, noName{})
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
