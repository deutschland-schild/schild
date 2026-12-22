package crawlers

import (
	"context"
	"testing"
	"time"

	cc "github.com/deutschland-schild/schild/contract/crawlers"
	"github.com/deutschland-schild/schild/gateway/internal/core/verdict"
)

func TestControlInspectAsVerdictStage(t *testing.T) {
	c := New(engine(t), time.Now())
	if c.StageID() != "crawlers" {
		t.Fatalf("StageID: want crawlers, got %q", c.StageID())
	}

	// No policy configured -> ActionPass.
	v := c.Inspect(context.Background(), &verdict.Request{
		Site:      "site-a",
		UserAgent: "GPTBot/1.0",
	})
	if v.Action != verdict.ActionPass {
		t.Fatalf("empty policy: want pass, got %+v", v)
	}

	// Configure a policy blocking AI training bots.
	st := NewState()
	st.Entries["site-a"] = &Entry{
		Policy: cc.Policy{
			Categories: map[string]string{"ai_training": cc.Block},
		}.Normalize(),
	}
	c.Set(st)

	v = c.Inspect(context.Background(), &verdict.Request{
		Site:      "site-a",
		UserAgent: "GPTBot/1.0",
	})
	if v.Action != verdict.ActionBlock || v.Stage != "crawlers" || v.Reason != "crawler:category" {
		t.Fatalf("blocked crawler: unexpected verdict %+v", v)
	}

	// Ordinary browser passes.
	v = c.Inspect(context.Background(), &verdict.Request{
		Site:      "site-a",
		UserAgent: "Mozilla/5.0",
	})
	if v.Action != verdict.ActionPass {
		t.Fatalf("normal browser: want pass, got %+v", v)
	}
}
