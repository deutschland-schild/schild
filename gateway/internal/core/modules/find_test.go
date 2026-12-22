package modules

import (
	"strings"
	"testing"
)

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
	var running []SchildService
	c := SchildCore{Services: func() []SchildService { return running }}
	if _, ok, err := Find[hasName](c); ok || err != nil || len(All[hasName](c)) != 0 {
		t.Fatal("found a module in a gateway without modules")
	}
	// What is added after Core was handed out is found too.
	running = []SchildService{plain{}, named{name: "a"}, named{name: "b"}}
	if all := All[hasName](c); len(all) != 2 || all[0].Name() != "a" || all[1].Name() != "b" {
		t.Fatalf("All: %v", all)
	}
	if _, ok, err := Find[hasName](c); ok || err == nil || !strings.Contains(err.Error(), "2 modules") || !strings.Contains(err.Error(), "modules.hasName") || !strings.Contains(err.Error(), "modules.named, modules.named") {
		t.Fatalf("Find with two of them: %v %v", ok, err)
	}
	running = running[:2]
	if one, ok, err := Find[hasName](c); !ok || err != nil || one.Name() != "a" {
		t.Fatalf("Find: %v %v %v", one, ok, err)
	}
}
