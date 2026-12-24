//go:build !release

package apptest

import (
	"fmt"
	"reflect"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	hot_path "github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/impl/request_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/released_clients"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf/for_hot_path"
)

// Module returns the module of the gateway that runs now and has the type M.
func Module[M any](h *Harness) M {
	h.T.Helper()
	found, ok := moduleOf[M](h.Gateway)
	if !ok {
		h.T.Fatalf("the gateway runs no %s", reflect.TypeFor[M]())
	}
	return found
}

// ModuleOf is Module for a gateway without a harness. A build without the module is a mistake
// of the test.
func ModuleOf[M any](gw *core.Gateway) M {
	found, ok := moduleOf[M](gw)
	if !ok {
		panic(fmt.Sprintf("the gateway runs no %s", reflect.TypeFor[M]()))
	}
	return found
}

func moduleOf[M any](gw *core.Gateway) (found M, ok bool) {
	for _, m := range gw.RunningModules() {
		if m, ok := m.(M); ok {
			return m, true
		}
	}
	return found, false
}

// ReleasedClientsOf are the clients the operator released in gw.
func ReleasedClientsOf(gw *core.Gateway) released_clients.EditsReleasedClients {
	return ModuleOf[released_clients.EditsReleasedClients](gw)
}

// HotPathOf is the hot path of the config that runs in gw.
func HotPathOf(gw *core.Gateway) *hot_path.HotPathService {
	return gw.HotPath().(*hot_path.HotPathService)
}

// InspectStageOf is the stage of schild.waf in gw.
func InspectStageOf(gw *core.Gateway) *for_hot_path.InspectStage {
	return GateOf(gw).Modules().Inspect.(*for_hot_path.InspectStage)
}

// GateOf is the gate that checks the requests of gw.
func GateOf(gw *core.Gateway) *request_path.Gate { return HotPathOf(gw).Gate() }
