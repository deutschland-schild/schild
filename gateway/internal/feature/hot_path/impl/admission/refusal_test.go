package admission

import (
	"fmt"
	"testing"

	"github.com/deutschland-schild/schild/contract/bodylimit"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path/hard_limits"
)

func TestRefusalOf(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
		want   *hard_limits.LimitError
	}{
		{429, bodylimit.CodeClientShare, hard_limits.ErrBodyShare}, {503, bodylimit.CodeClientShare, hard_limits.ErrBodyShareBusy},
		{429, bodylimit.CodeWaitingShare, hard_limits.ErrBodyWaitShare}, {503, bodylimit.CodeWaitingShare, hard_limits.ErrBodyWaitShareBusy},
		{429, bodylimit.CodeRequestShare, hard_limits.ErrRequestShare}, {503, bodylimit.CodeRequestShare, hard_limits.ErrRequestShareBusy},
		{503, bodylimit.CodeRequestBusy, hard_limits.ErrRequestBusy}, {503, bodylimit.CodeBusy, hard_limits.ErrBodyBusy},
	} {
		got := RefusalOf(c.status, c.code)
		if got != c.want || got.Status != c.status || got.Code != c.code {
			t.Fatalf("%s", fmt.Sprint(c.status, c.code, got))
		}
	}
}
