package admission

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/feature/hot_path/hard_limits"
)

func TestRefusalOf(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
		want   *hard_limits.LimitError
	}{
		{429, bodylimit.CodeClientShare, errBodyShare}, {503, bodylimit.CodeClientShare, ErrBodyShareBusy},
		{429, bodylimit.CodeWaitingShare, errBodyWaitShare}, {503, bodylimit.CodeWaitingShare, ErrBodyWaitShareBusy},
		{429, bodylimit.CodeRequestShare, errRequestShare}, {503, bodylimit.CodeRequestShare, ErrRequestShareBusy},
		{503, bodylimit.CodeRequestBusy, ErrRequestBusy}, {503, bodylimit.CodeBusy, hard_limits.ErrBodyBusy},
	} {
		got := RefusalOf(c.status, c.code)
		if got != c.want || got.Status != c.status || got.Code != c.code {
			t.Fatalf("%s", fmt.Sprint(c.status, c.code, got))
		}
	}
}

// A shared address never gets a 429.
func TestWaitShareOnSharedAddressIsBusy(t *testing.T) {
	if ErrBodyWaitShareBusy.Status != http.StatusServiceUnavailable || errBodyWaitShare.Status != http.StatusTooManyRequests {
		t.Fatal("status")
	}
}
