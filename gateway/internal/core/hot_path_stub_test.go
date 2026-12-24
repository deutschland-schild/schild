package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

// hotPathStub stands for the hot path in tests that send no request.
type hotPathStub struct{ modules.TakesRequests }

func (hotPathStub) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (hotPathStub) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (hotPathStub) Start()                       {}
func (hotPathStub) Stop()                        {}
func (hotPathStub) TakeOver()                    {}
