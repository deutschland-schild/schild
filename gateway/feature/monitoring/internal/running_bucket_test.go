package internal

import (
	"testing"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/config"
	"github.com/deutschland-schild/schild/gateway/feature/monitoring/internal/host_sampler"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/server_files"
)

// What schild stopped a few minutes ago is in the KPIs, the breakdown and the series, though its
// 10 min bucket still runs. A running bucket is no gap.
func TestRunningBucketCountsFromItsMinutes(t *testing.T) {
	base := time.Now().UTC().Truncate(10 * time.Minute).Add(-2 * time.Hour)
	// The first bucket of a process is always partial, so it starts one earlier.
	started := base.Add(-601 * time.Second)
	m, err := NewMonitor(MonitorConfig{StoragePath: t.TempDir(), Keep: config.KeepConfig{TenSeconds: config.DefaultKeepTenSeconds, Minute: config.DefaultKeepMinute, TenMinutes: config.DefaultKeepTenMinutes},
		Sampler: host_sampler.HostSamplerConfig{Root: server_files.NewRoot(t), Linux: true, Host: true, Started: started, Version: "test"}, RunningWebsites: testSites(t)}, started)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	calls, inFinished := 0, 0
	for s := -599; s <= 600+4*60; s++ {
		m.flushWrites()
		if s > 0 && s%10 == 1 {
			siteTrafficMix(m)
			calls++
			if s <= 600 {
				inFinished++
			}
		}
		m.Tick(base.Add(time.Duration(s) * time.Second))
	}
	m.flushWrites()
	const shopPerCall = 6
	now := base.Add((600 + 4*60) * time.Second)
	if calls == inFinished {
		t.Fatal("no traffic in the running bucket")
	}

	k, err := m.Kpis("shop.example.org", base, now, nil, now)
	if err != nil || k.Requests.Value == nil {
		t.Fatalf("%v %+v", err, k.Requests)
	}
	if got, want := *k.Requests.Value, float64(calls*shopPerCall); got != want {
		t.Errorf("requests %v, want %v (without the running bucket %d)", got, want, inFinished*shopPerCall)
	}
	if k.Requests.Partial || k.Requests.GapKind != "" {
		t.Errorf("the running bucket counts as a gap: %+v", k.Requests)
	}
	finished, _ := m.Kpis("shop.example.org", base, base.Add(600*time.Second), nil, now)
	if *k.Stopped.Value <= *finished.Stopped.Value {
		t.Errorf("stopped %v, want more than the %v of the finished bucket", *k.Stopped.Value, *finished.Stopped.Value)
	}

	b, err := m.Breakdown("status_class", base, now, "shop.example.org", nil, 10, now)
	if err != nil || b.Partial || b.Total.Requests != int64(calls*shopPerCall) {
		t.Errorf("breakdown: %v partial %v requests %d, want %d", err, b.Partial, b.Total.Requests, calls*shopPerCall)
	}
	s, err := m.Series(monitoring.SeriesQuery{Metrics: []string{"traffic.requests:rate"}, From: base, To: now, Resolution: string(cm.Res10m), Site: "shop.example.org"}, now)
	if err != nil {
		t.Fatal(err)
	}
	values := s.Series[0].Values
	if last := values[len(values)-1]; last == nil || *last < 0.5 || *last > 0.7 {
		t.Errorf("the running point has no rate of about 0.6 requests a second: %v", last)
	}
	if len(s.Partial) == 0 || !s.Partial[len(s.Partial)-1] {
		t.Error("the running point is not marked as still counting")
	}
}
