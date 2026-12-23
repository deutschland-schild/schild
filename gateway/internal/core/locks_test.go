//go:build !release

package core_test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/core"
	accesslock "github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl"
)

// locks are the access locks of a gateway.
func locks(t testing.TB, gw *core.Gateway) *accesslock.AccessLockService {
	t.Helper()
	return core.RunningModule[*accesslock.AccessLockService](t, gw)
}
