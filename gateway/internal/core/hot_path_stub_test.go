package core

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// hotPathStub stands for the hot path in tests that send no request. It is a hot_path.HotPath, because
// features look for one in Connect.
type hotPathStub struct{ hot_path.HotPath }

func (hotPathStub) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }
func (hotPathStub) StopSlot() modules.StopSlot   { return modules.StopSlotFeatures }
func (hotPathStub) Start()                       {}
func (hotPathStub) Stop()                        {}
func (hotPathStub) TakeOver()                    {}
