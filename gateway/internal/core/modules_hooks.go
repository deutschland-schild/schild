//go:build !release

package core

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// RunningModules are the modules that run now, for the tests of other packages
// (apptest.Module). TEST ONLY.
func (gw *Gateway) RunningModules() []modules.SchildService { return gw.modules.Load().running }
