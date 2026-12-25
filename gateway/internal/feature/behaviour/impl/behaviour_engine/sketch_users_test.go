package behaviour_engine

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/netclass"
)

// The HyperLogLog sketch alone cannot hold a threshold of 10: with 64
// registers it estimates 9.7 for nine items that fall into nine registers,
// and the engine rounded that to 10. This pins the reason for the change in
// userSketch (clients were blocked for credential stuffing after 9 user names).
func TestHLLAloneCountsNineAsTen(t *testing.T) {
	h := newHLL(6)
	for i := range uint64(9) {
		h.add(i<<58 | 1<<40) // register i, any rank
	}
	if got := int(h.estimate() + 0.5); got != 10 {
		t.Fatalf("nine items in nine of 64 registers: estimate %.2f rounds to %d, want 10", h.estimate(), got)
	}
}

// A userSketch counts the first userExact distinct names one by one: never a
// name more than was sent, whatever registers the hashes fall into.
func TestUserSketchCountsFirstNamesExactly(t *testing.T) {
	const window = int64(600e9)
	rng := rand.New(rand.NewPCG(39, 2))
	for trial := range 2000 {
		u := &userSketch{h: newHLL(6)}
		seen16 := map[uint16]bool{}
		distinct := 0
		for n := 1; n <= userExact; n++ {
			x := rng.Uint64()
			if !seen16[uint16(x)] {
				seen16[uint16(x)] = true
				distinct++
			}
			got := u.add(1, window, x)
			if got != distinct {
				t.Fatalf("trial %d: %d names sent, %d with different low bits, counted %d", trial, n, distinct, got)
			}
			if got > n {
				t.Fatalf("trial %d: counted %d for %d names", trial, got, n)
			}
			// The same name again changes nothing.
			if again := u.add(2, window, x); again != got {
				t.Fatalf("trial %d: a repeated name moved the count from %d to %d", trial, got, again)
			}
		}
	}
}

// Over userExact names the sketch answers, and the count never falls back
// under what was counted one by one. A new window starts from zero.
func TestUserSketchOverTheExactRangeAndNewWindow(t *testing.T) {
	const window = int64(600e9)
	rng := rand.New(rand.NewPCG(39, 3))
	u := &userSketch{h: newHLL(6)}
	last := 0
	for n := 1; n <= 400; n++ {
		got := u.add(1, window, rng.Uint64())
		if n > userExact+8 && got <= userExact {
			t.Fatalf("%d names counted as %d", n, got)
		}
		if got < last && n <= userExact {
			t.Fatalf("the count fell from %d to %d at %d names", last, got, n)
		}
		last = got
	}
	if last < 300 || last > 500 {
		t.Fatalf("400 names estimated as %d", last)
	}
	if got := u.add(1+window, window, rng.Uint64()); got != 1 {
		t.Fatalf("first name of a new window counted as %d", got)
	}
}

// The scenario fires at the threshold and not one name under it, for any
// set of names: 9 distinct names never fire, the tenth does and reports 10.
func TestCredentialStuffingFiresAtTheThresholdNotBefore(t *testing.T) {
	for trial := range 300 {
		e, r, c := newEngine(modes(nil))
		ip := fmt.Sprintf("198.51.%d.%d", 100+trial/250, trial%250+1)
		login := func(user int) {
			rq := req(c, ip, netclass.Residential, "POST", "/wp-login.php")
			check(e, rq)
			e.Observe(rq, Outcome{Forwarded: true, Response: Response{Status: 200}, HasUser: true, UserHash: HashUser(fmt.Sprintf("t%d-user%d@example.org", trial, user))})
			c.add(30 * time.Second) // slow, so login_bruteforce does not fire first
		}
		hits := func() (n, count int) {
			for _, h := range r.triggered() {
				if h.Scenario == config.ScenarioCredentialStuffing && h.Scope == "client" {
					n, count = n+1, h.Count
				}
			}
			return
		}
		for i := range 9 {
			login(i)
		}
		if n, _ := hits(); n != 0 {
			t.Fatalf("trial %d: credential_stuffing fired after 9 distinct names", trial)
		}
		login(3) // a name used before is not a tenth name
		if n, _ := hits(); n != 0 {
			t.Fatalf("trial %d: a repeated name fired credential_stuffing", trial)
		}
		login(9)
		if n, count := hits(); n != 1 || count != 10 {
			t.Fatalf("trial %d: after the tenth name: %d hits, count %d, want 1 hit with count 10", trial, n, count)
		}
	}
}
