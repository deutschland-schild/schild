//go:build !release

package core_test

import (
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
)

// AC-3 of RFC-0174: without the hot path nothing would check the requests, so the gateway
// does not start, also with every other module there is.
func TestGatewayWithoutHotPathIsRefused(t *testing.T) {
	h := apptest.New(t, apptest.Options{Without: "schild.hot_path", NewFails: true})
	if !strings.Contains(h.NewErr.Error(), "hot_path.HotPath") || !strings.Contains(h.NewErr.Error(), "required") {
		t.Fatalf("%v, want an error that names the module", h.NewErr)
	}
}
