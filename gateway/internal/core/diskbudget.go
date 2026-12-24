package core

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
)

// StorageBudget returns the last disk budget check (ADR-0011; nil before the
// first one).
func (gw *Gateway) StorageBudget() *diskbudget.Figures { return gw.budget.Load() }

// checkStorageBudget compares the bounds with the file system of
// storage.path and hands the storage_budget hint to the monitor (at start
// and once an hour). `schild run` refused to start before when the budget
// exceeds the file system; a verdict change is logged once.
func (gw *Gateway) checkStorageBudget() {
	n := 0
	if gw.Sites != nil {
		if v := gw.Sites.View(); v != nil {
			n = len(v.Websites())
		}
	}
	f, err := diskbudget.Check(gw.Config(), gw.monitoringBounds(), gw.dataDir, n)
	if err != nil {
		gw.log.Warn("storage budget not checked", "err", err)
		return
	}
	prev := gw.budget.Swap(&f)
	if gw.Monitor != nil {
		gw.Monitor.SetStorageBudget(f.Hint())
	}
	if prev != nil && prev.Verdict == f.Verdict {
		return
	}
	args := []any{"path", f.Path, "budget", diskbudget.MiB(f.BudgetBytes), "used", diskbudget.MiB(f.UsedBytes),
		"available", diskbudget.MiB(f.AvailBytes), "total", diskbudget.MiB(f.TotalBytes), "reserve", diskbudget.MiB(f.ReserveBytes)}
	switch f.Verdict {
	case storage.BudgetOK:
		gw.log.Info("storage budget fits", args...)
	case storage.BudgetHint:
		gw.log.Warn("storage budget: filling schild's bounds would leave less than the reserve available (hint storage_budget)", args...)
	default:
		gw.log.Warn("storage budget exceeds the file system", append(args, "err", f.Err())...)
	}
}

// storageBudgetLoop checks the budget at start and once an hour.
func (gw *Gateway) storageBudgetLoop(ctx context.Context) {
	gw.checkStorageBudget()
	every(ctx, time.Hour, gw.checkStorageBudget)
}
