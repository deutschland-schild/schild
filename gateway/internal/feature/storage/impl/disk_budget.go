package impl

import (
	"context"
	"time"

	contract "github.com/deutschland-schild/schild/contract/storage"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/diskbudget"
)

// checkDiskBudgetRegularly checks the budget at the start and once an hour.
func (s *StorageState) checkDiskBudgetRegularly(ctx context.Context) {
	s.checkDiskBudget()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hourly.C:
			s.checkDiskBudget()
		}
	}
}

// checkDiskBudget compares the bounds with the file system of storage.path and hands the
// hint storage_budget to the monitoring. `schild run` refused to start before when the
// budget exceeds the file system; a verdict change is logged once.
func (s *StorageState) checkDiskBudget() {
	counting, log := s.latest.Load().monitoring, s.core.Log
	websites := 0
	if view := s.core.Sites.View(); view != nil {
		websites = len(view.Websites())
	}
	f, err := diskbudget.Check(s.core.Config(), counting.StorageBounds(), s.core.DataDir, websites)
	if err != nil {
		log.Warn("storage budget not checked", "err", err)
		return
	}
	prev := s.budget.Swap(&f)
	if numbers := counting.Numbers(); numbers != nil {
		numbers.SetStorageBudget(f.Hint())
	}
	if prev != nil && prev.Verdict == f.Verdict {
		return
	}
	args := []any{"path", f.Path, "budget", diskbudget.MiB(f.BudgetBytes), "used", diskbudget.MiB(f.UsedBytes),
		"available", diskbudget.MiB(f.AvailBytes), "total", diskbudget.MiB(f.TotalBytes), "reserve", diskbudget.MiB(f.ReserveBytes)}
	switch f.Verdict {
	case contract.BudgetOK:
		log.Info("storage budget fits", args...)
	case contract.BudgetHint:
		log.Warn("storage budget: filling schild's bounds would leave less than the reserve available (hint storage_budget)", args...)
	default:
		log.Warn("storage budget exceeds the file system", append(args, "err", f.Err())...)
	}
}
