package allowlist_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
	"github.com/deutschland-schild/schild/gateway/internal/core/verdict"
	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
)

func TestListInspectAsVerdictStage(t *testing.T) {
	l := allowlist.New()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	l.Set([]store.AllowEntry{
		{ID: "al_bypass", IP: "198.51.100.10", Level: modules.AllowBypassWAF},
		{ID: "al_noblock", IP: "198.51.100.20", Level: modules.AllowNoBlock},
	})

	if l.StageID() != "allowlist" {
		t.Fatalf("StageID: want allowlist, got %q", l.StageID())
	}

	v := l.Inspect(context.Background(), &verdict.Request{
		ClientIP: netip.MustParseAddr("198.51.100.10"),
		Now:      now,
	})
	if v.Action != verdict.ActionAllow || v.RuleID != "al_bypass" || v.Reason != "allowlist:bypass_waf" {
		t.Fatalf("bypass entry: unexpected verdict %+v", v)
	}

	v = l.Inspect(context.Background(), &verdict.Request{
		ClientIP: netip.MustParseAddr("198.51.100.20"),
		Now:      now,
	})
	if v.Action != verdict.ActionPass || v.RuleID != "al_noblock" || v.Reason != "allowlist:no_block" {
		t.Fatalf("no_block entry: unexpected verdict %+v", v)
	}

	v = l.Inspect(context.Background(), &verdict.Request{
		ClientIP: netip.MustParseAddr("203.0.113.5"),
		Now:      now,
	})
	if v.Action != verdict.ActionPass || v.RuleID != "" {
		t.Fatalf("unlisted IP: unexpected verdict %+v", v)
	}
}
