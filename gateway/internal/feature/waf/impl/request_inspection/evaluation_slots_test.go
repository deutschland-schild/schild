package request_inspection

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/gateway/internal/lib/clientip"
)

func TestDefaultEvalLimits(t *testing.T) {
	l := defaultEvalLimits()
	if l.MaxConcurrent < 2 || l.MaxHeavy < 1 || l.MaxHeavy > l.MaxConcurrent || l.QueueWait != defaultQueueWait || l.HeavyBody != defaultHeavyBody {
		t.Fatalf("defaults: %+v", l)
	}
	if l := (EvalLimits{MaxConcurrent: 3, MaxHeavy: 9}).norm(); l.MaxHeavy != 1 {
		t.Fatalf("heavy slots above the expensive cap: %+v", l)
	}
}

// Reserved evaluation slots (ADR-0014 amendment 2026-10-29): whatever MaxHeavy
// asks for, expensive evaluations get at most config.ExpensiveEvalSlots(n)
// of n slots, and under a flood of expensive evaluations the reserved
// slots still admit cheap ones.
func TestReservedEvalSlots(t *testing.T) {
	for n := 1; n <= 40; n++ {
		want := min(config.ExpensiveEvalSlots(n), n)
		for _, asked := range []int{0, 1, n / 2, n, 2 * n, 1024} {
			l := (EvalLimits{MaxConcurrent: n, MaxHeavy: asked}).norm()
			if l.MaxHeavy > want || asked <= 0 && l.MaxHeavy != want || asked > 0 && l.MaxHeavy != min(asked, want) {
				t.Fatalf("n %d asked %d: heavy %d, want <= %d", n, asked, l.MaxHeavy, want)
			}
		}
	}
	for _, n := range []int{2, 3, 4, 7, 16} {
		p := newEvalPool(EvalLimits{MaxConcurrent: n, MaxHeavy: n, PerClient: n, MemBudget: 1 << 40, QueueWait: time.Millisecond})
		var rel []func()
		heavy := 0
		for {
			r, ok := p.acquire(Cost{Heavy: true, Mem: 1})
			if !ok {
				break
			}
			rel = append(rel, r)
			heavy++
		}
		if heavy != config.ExpensiveEvalSlots(n) {
			t.Fatalf("n %d: %d expensive evaluations admitted, want %d", n, heavy, config.ExpensiveEvalSlots(n))
		}
		for range config.ReservedEvalSlots(n) {
			r, ok := p.acquire(Cost{Mem: 1})
			if !ok {
				t.Fatalf("n %d: reserved slot not free for a cheap evaluation", n)
			}
			rel = append(rel, r)
		}
		for _, r := range rel {
			r()
		}
	}
}

// Rotating /64s inside one /48 does not collect a share per /64 (security
// review 2.3); another /48 and a shared address class are not affected.
func TestIPv6NetShare(t *testing.T) {
	p := newEvalPool(EvalLimits{MaxConcurrent: 64, MaxHeavy: 32, PerClient: 2, QueueWait: time.Millisecond})
	limit := config.NetEvalShare(32)
	var rel []func()
	defer func() {
		for _, r := range rel {
			r()
		}
	}()
	addr := func(net, i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", net, i)) }
	heavy := func(a netip.Addr, shared bool) Cost {
		return Cost{Heavy: true, Mem: 1 << 20, Client: clientip.ClientKey(a), Net: netKey(a), Shared: shared}
	}
	for i := range limit {
		r, ok := p.acquire(heavy(addr(1, i), false))
		if !ok {
			t.Fatalf("evaluation %d refused", i)
		}
		rel = append(rel, r)
	}
	if _, ok := p.acquire(heavy(addr(1, limit), false)); ok {
		t.Fatal("a further /64 of the same /48 got past the /48 share")
	}
	if r, ok := p.acquire(heavy(addr(2, 0), false)); !ok {
		t.Fatal("another /48 refused")
	} else {
		rel = append(rel, r)
	}
	if r, ok := p.acquire(heavy(addr(1, limit+1), true)); !ok {
		t.Fatal("mobile address under the /48 refused")
	} else {
		rel = append(rel, r)
	}
	if netKey(netip.MustParseAddr("203.0.113.7")) != "" {
		t.Fatal("IPv4 has no /48 key")
	}
}

// FEAT-02 finding 3: the /48 cap binds with the limits the gateway really
// derives from its slot count, where one /48 used to fill every expensive
// slot, and leaves the other half to everybody else. No PerClient by hand.
func TestIPv6NetShareBindsAtRealSlotCounts(t *testing.T) {
	addr := func(net, i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", net, i)) }
	heavy := func(a netip.Addr, shared bool) Cost {
		return Cost{Heavy: true, Mem: 1 << 10, Client: clientip.ClientKey(a), Net: netKey(a), Shared: shared}
	}
	for _, slots := range []int{2, 3, 4, 8, 12, 16, 18, 24, 32, 64, 128, 1024} {
		t.Run(fmt.Sprint(slots), func(t *testing.T) {
			lim := EvalLimits{MaxConcurrent: slots, QueueWait: time.Millisecond}.norm()
			p := newEvalPool(lim)
			var rel []func()
			defer func() {
				for _, r := range rel {
					r()
				}
			}()
			got := 0
			for i := range lim.MaxHeavy + 8 {
				if r, ok := p.acquire(heavy(addr(1, i), false)); ok {
					rel = append(rel, r)
					got++
				}
			}
			want := config.NetEvalShare(lim.MaxHeavy)
			if got != want {
				t.Fatalf("MaxHeavy %d: one /48 got %d expensive evaluations, want %d", lim.MaxHeavy, got, want)
			}
			if lim.MaxHeavy > 1 && got >= lim.MaxHeavy {
				t.Fatalf("one /48 holds every one of the %d expensive slots", lim.MaxHeavy)
			}
			// Every other /48 together gets the rest.
			for i := range lim.MaxHeavy - got {
				r, ok := p.acquire(heavy(addr(2+i, 0), false))
				if !ok {
					t.Fatalf("another /48 refused with %d of %d expensive slots taken", got+i, lim.MaxHeavy)
				}
				rel = append(rel, r)
			}
		})
	}
}

// FEAT-02: the exemption stays observable: a carrier's /48 is not capped, one
// mobile address has its own share and many of them fill the expensive slots.
func TestIPv6NetShareExemptsShared(t *testing.T) {
	lim := EvalLimits{MaxConcurrent: 12, QueueWait: time.Millisecond}.norm()
	p := newEvalPool(lim)
	var rel []func()
	defer func() {
		for _, r := range rel {
			r()
		}
	}()
	for i := range lim.MaxHeavy {
		a := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i))
		r, ok := p.acquire(Cost{Heavy: true, Mem: 1 << 10, Client: clientip.ClientKey(a), Net: netKey(a), Shared: true})
		if !ok {
			t.Fatalf("mobile client %d of %d refused", i, lim.MaxHeavy)
		}
		rel = append(rel, r)
	}
}

// FEAT-02: an honest network: several normal clients in one /48 are not hit. Cheap
// requests never touch the share, however many at once, and expensive ones
// that do not overlap never meet it.
func TestIPv6NetShareLeavesAnHonestNetworkAlone(t *testing.T) {
	for _, slots := range []int{4, 8, 12} {
		lim := EvalLimits{MaxConcurrent: slots, QueueWait: 50 * time.Millisecond}.norm()
		p := newEvalPool(lim)
		cost := func(i int, heavy bool) Cost {
			a := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i))
			return Cost{Heavy: heavy, Mem: 1 << 10, Client: clientip.ClientKey(a), Net: netKey(a)}
		}
		var rel []func()
		for i := range slots {
			r, ok := p.acquire(cost(i, false))
			if !ok {
				t.Fatalf("%d slots: cheap request %d refused", slots, i)
			}
			rel = append(rel, r)
		}
		for _, r := range rel {
			r()
		}
		for i := range 40 {
			r, ok := p.acquire(cost(i, true))
			if !ok {
				t.Fatalf("%d slots: expensive request %d of a quiet /48 refused", slots, i)
			}
			r()
		}
		// As many at once as the share: an office saving a few large forms.
		rel = rel[:0]
		for i := range config.NetEvalShare(lim.MaxHeavy) {
			r, ok := p.acquire(cost(i, true))
			if !ok {
				t.Fatalf("%d slots: overlapping expensive request %d refused", slots, i)
			}
			rel = append(rel, r)
		}
		for _, r := range rel {
			r()
		}
		if p.busy.Load() != 0 {
			t.Fatalf("%d slots: %d refused", slots, p.busy.Load())
		}
	}
}

// One client cannot hold more than its share of the expensive slots; a
// cgnat or mobile address (many people) gets sharedFactor times as much.
func TestPerClientShare(t *testing.T) {
	p := newEvalPool(EvalLimits{MaxConcurrent: 32, MaxHeavy: 12, PerClient: 2, QueueWait: time.Millisecond})
	heavy := func(client string, shared bool) Cost {
		return Cost{Heavy: true, Mem: 1 << 20, Client: client, Shared: shared}
	}
	var rel []func()
	for range 2 {
		r, ok := p.acquire(heavy("198.51.100.7", false))
		if !ok {
			t.Fatal("first two expensive evaluations of a client refused")
		}
		rel = append(rel, r)
	}
	if _, ok := p.acquire(heavy("198.51.100.7", false)); ok {
		t.Fatal("third expensive evaluation of one client admitted")
	}
	if p.clientBusy.Load() != 1 {
		t.Fatalf("client busy %d", p.clientBusy.Load())
	}
	// Other clients and cheap requests of the same client are not affected.
	if r, ok := p.acquire(heavy("198.51.100.8", false)); !ok {
		t.Fatal("another client refused")
	} else {
		rel = append(rel, r)
	}
	if r, ok := p.acquire(Cost{Mem: 1 << 20, Client: "198.51.100.7"}); !ok {
		t.Fatal("cheap request of the client refused")
	} else {
		rel = append(rel, r)
	}
	n := 0
	for {
		r, ok := p.acquire(heavy("100.64.12.34", true))
		if !ok {
			break
		}
		rel = append(rel, r)
		n++
	}
	if n != 2*sharedFactor {
		t.Fatalf("cgnat address got %d expensive evaluations, want %d", n, 2*sharedFactor)
	}
	for _, r := range rel {
		r()
	}
	if r, ok := p.acquire(heavy("198.51.100.7", false)); !ok {
		t.Fatal("share not released")
	} else {
		r()
	}
	if len(p.clients) != 0 || p.inFlight.Load() != 0 {
		t.Fatalf("leak: clients %v in flight %d", p.clients, p.inFlight.Load())
	}
}

// The memory budget bounds expensive evaluations whatever the slot count.
func TestMemoryBudgetBoundsExpensiveEvaluations(t *testing.T) {
	p := newEvalPool(EvalLimits{MaxConcurrent: 64, MaxHeavy: 32, PerClient: 64, MemBudget: 100 << 20, QueueWait: time.Millisecond})
	c := Cost{Heavy: true, Mem: 30 << 20}
	var rel []func()
	for range 3 {
		r, ok := p.acquire(c)
		if !ok {
			t.Fatal("within the budget refused")
		}
		rel = append(rel, r)
	}
	if _, ok := p.acquire(c); ok {
		t.Fatal("over the memory budget admitted")
	}
	if p.memInUse.Load() != 90<<20 {
		t.Fatalf("mem in use %d", p.memInUse.Load())
	}
	// Cheap evaluations do not count against the budget.
	if r, ok := p.acquire(Cost{Mem: 4 << 20}); !ok {
		t.Fatal("cheap evaluation refused while the budget is used")
	} else {
		r()
	}
	// One evaluation larger than the whole budget runs alone.
	for _, r := range rel {
		r()
	}
	big, ok := p.acquire(Cost{Heavy: true, Mem: 500 << 20})
	if !ok {
		t.Fatal("evaluation larger than the budget refused when alone")
	}
	if _, ok := p.acquire(c); ok {
		t.Fatal("admitted next to an evaluation that uses the whole budget")
	}
	big()
	if p.memInUse.Load() != 0 {
		t.Fatalf("mem in use %d after release", p.memInUse.Load())
	}
}
