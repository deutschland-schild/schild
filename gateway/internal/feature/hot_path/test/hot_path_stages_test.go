//go:build !release

package test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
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
	apptest.ModuleOf[geo.CalledFromHotPath](gw)
	apptest.ModuleOf[allowlist.CalledFromHotPath](gw)
	apptest.ModuleOf[accesslock.CalledFromHotPath](gw)
	apptest.ModuleOf[crawlers.CalledFromHotPath](gw)
	apptest.ModuleOf[blocked_addresses.CalledFromHotPath](gw)
	apptest.ModuleOf[behaviour.CalledFromHotPath](gw)
	apptest.ModuleOf[humancheck.CalledFromHotPath](gw)
	apptest.ModuleOf[cluster.CalledFromHotPath](gw)
	apptest.ModuleOf[waf.CalledFromHotPath](gw)
	apptest.ModuleOf[hot_path.ProvidesFinishedStage](gw)
}
