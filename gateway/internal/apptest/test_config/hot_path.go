package test_config

import (
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// testHotPath stands in for the module schild.hot_path.
type testHotPath struct{ hot_path.HotPath }

// HotPath is the module schild.hot_path for others: it is ready, and no request comes.
func HotPath() modules.SchildService { return testHotPath{} }

func (testHotPath) Ready() bool { return true }

func (testHotPath) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (testHotPath) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (testHotPath) Start() {}

func (testHotPath) Stop() {}

var (
	_ modules.SchildService = testHotPath{}
	_ hot_path.HotPath      = testHotPath{}
)
