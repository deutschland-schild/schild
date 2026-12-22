//go:build !release

package app_test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	accesslock "github.com/deutschland-schild/schild/gateway/internal/feature/accesslock/impl"
)

// locks are the access locks of a gateway.
func locks(t testing.TB, a *app.App) *accesslock.AccessLockService {
	t.Helper()
	return app.RunningModule[*accesslock.AccessLockService](t, a)
}
