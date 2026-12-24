//go:build !release

package core_test

import (
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/core"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/impl"
)

// TestStorageBudgetChecked: the running gateway checks the disk budget at
// start (ADR-0011) with the metrics.db bound of its websites.
func TestStorageBudgetChecked(t *testing.T) {
	core.Parallel(t)
	h := apptest.New(t, apptest.Options{})
	deadline := time.Now().Add(5 * time.Second)
	kept := apptest.Module[*impl.StorageService](h)
	for kept.DiskBudget() == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	f := kept.DiskBudget()
	if f == nil {
		t.Fatal("no budget check after the start")
	}
	if f.TotalBytes <= 0 || f.BudgetBytes <= 0 || f.UsedBytes <= 0 || (f.Verdict != storage.BudgetOK && f.Verdict != storage.BudgetHint) {
		t.Errorf("%+v", f)
	}
	if apptest.NumbersOf(h.Gateway) != nil && f.MetricsBoundBytes == 0 {
		t.Error("metrics.db bound missing with monitoring on")
	}
}
