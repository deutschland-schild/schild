package modules

import "testing"

type plain struct{}

func (plain) Start() {}
func (plain) Stop()  {}

type named struct {
	plain
	name string
}

func (n named) Name() string { return n.name }

type hasName interface{ Name() string }

func TestAllAndFind(t *testing.T) {
	var running []Running
	c := Core{Running: func() []Running { return running }}
	if _, ok := Find[hasName](c); ok || len(All[hasName](c)) != 0 {
		t.Fatal("found a module in a gateway without modules")
	}
	// What is added after Core was handed out is found too.
	running = []Running{plain{}, named{name: "a"}, named{name: "b"}}
	if all := All[hasName](c); len(all) != 2 || all[0].Name() != "a" || all[1].Name() != "b" {
		t.Fatalf("All: %v", all)
	}
	if one, ok := Find[hasName](c); !ok || one.Name() != "a" {
		t.Fatalf("Find: %v %v", one, ok)
	}
}
