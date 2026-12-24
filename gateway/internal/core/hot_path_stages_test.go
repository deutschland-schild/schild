//go:build !release

package core_test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/feature/geo"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/humancheck"
	"github.com/deutschland-schild/schild/gateway/internal/feature/waf"
)

// TestStandardBuildHasEveryStage: a module that no longer fulfils its CalledFromHotPath would
// leave a gap that nobody notices, because the hot path takes it for a build without the module.
func TestStandardBuildHasEveryStage(t *testing.T) {
	gw := apptest.New(t, apptest.Options{}).Gateway
	core.RunningModule[geo.CalledFromHotPath](t, gw)
	core.RunningModule[allowlist.CalledFromHotPath](t, gw)
	core.RunningModule[accesslock.CalledFromHotPath](t, gw)
	core.RunningModule[crawlers.CalledFromHotPath](t, gw)
	core.RunningModule[blocked_addresses.CalledFromHotPath](t, gw)
	core.RunningModule[behaviour.CalledFromHotPath](t, gw)
	core.RunningModule[humancheck.CalledFromHotPath](t, gw)
	core.RunningModule[cluster.CalledFromHotPath](t, gw)
	core.RunningModule[waf.CalledFromHotPath](t, gw)
	core.RunningModule[hot_path.ProvidesFinishedStage](t, gw)
}
