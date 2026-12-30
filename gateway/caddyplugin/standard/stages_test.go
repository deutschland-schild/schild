package standard_test

import (
	"testing"

	_ "github.com/deutschland-schild/schild/gateway/caddyplugin/standard"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/loaded_build"
)

// AC-5 of RFC-0174: the hot path takes a module that does not fulfil its CalledFromHotPath
// for a build without the module, and says nothing. In this build that would be a check that is
// missing.
func TestNoStageIsAbsentInTheStandardBuild(t *testing.T) {
	if absent := loaded_build.LoadBuild(t).AbsentStages(); len(absent) > 0 {
		t.Errorf("the connected hot path has nobody for %q", absent)
	}
}
