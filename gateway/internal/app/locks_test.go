//go:build !release

package app_test

import (
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/app"
	"github.com/deutschland-schild/schild/gateway/internal/feature/accesslock"
)

// locks are the access locks of a gateway.
func locks(t testing.TB, a *app.App) *accesslock.Service {
	t.Helper()
	return app.RunningModule[*accesslock.Service](t, a)
}
