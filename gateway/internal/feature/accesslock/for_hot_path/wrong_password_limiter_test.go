package for_hot_path

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := newWrongPasswordLimiter()
	now := time.Now()
	k := limiterKey{website: "a", prefix: loginPrefix(netip.MustParseAddr("198.51.100.7"))}
	if k.prefix.String() != "198.51.100.0/24" || loginPrefix(netip.MustParseAddr("2001:db8:1:2::1")).String() != "2001:db8:1::/48" {
		t.Fatalf("prefix %s", k.prefix)
	}
	for i := 1; i < WrongPasswordLimit; i++ {
		if _, newly := l.fail(k, now); newly {
			t.Fatalf("locked after %d", i)
		}
	}
	until, newly := l.fail(k, now)
	if !newly || !until.Equal(now.Add(lockoutDuration)) {
		t.Fatalf("lockout %v %v", until, newly)
	}
	if _, locked := l.lockedOut(k, now.Add(lockoutDuration-time.Second)); !locked {
		t.Fatal("not locked")
	}
	if _, locked := l.lockedOut(k, now.Add(lockoutDuration)); locked {
		t.Fatal("lockout does not end")
	}
	// Guesses spread wider than the window do not add up.
	k2 := limiterKey{website: "a", prefix: loginPrefix(netip.MustParseAddr("203.0.113.1"))}
	for i := 0; i < 2*WrongPasswordLimit; i++ {
		if _, newly := l.fail(k2, now.Add(time.Duration(i)*wrongPasswordWindow/4)); newly && i < WrongPasswordLimit {
			t.Fatalf("locked at %d", i)
		}
	}
}

func TestLimiterBounded(t *testing.T) {
	l := newWrongPasswordLimiter()
	now := time.Now()
	for i := 0; i < maxLimiterKeys+100; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}) // one /24 each
		l.fail(limiterKey{website: "a", prefix: loginPrefix(ip)}, now)
	}
	if len(l.byKey) != maxLimiterKeys+1 {
		t.Fatalf("%d keys, want %d and the overflow key", len(l.byKey), maxLimiterKeys)
	}
}

// Past maxLimiterKeys new prefixes share the overflow key: its lockout holds for them
// too, else spreading guesses over many prefixes would never be locked.
func TestLimiterOverflowLocks(t *testing.T) {
	l := newWrongPasswordLimiter()
	now := time.Now()
	for i := 0; i < maxLimiterKeys; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}) // one /24 each
		l.fail(limiterKey{website: "a", prefix: loginPrefix(ip)}, now)
	}
	fresh := func(i int) limiterKey {
		return limiterKey{website: "a", prefix: loginPrefix(netip.AddrFrom4([4]byte{172, 16, byte(i), 1}))}
	}
	for i := 0; i < WrongPasswordLimit; i++ {
		if _, locked := l.lockedOut(fresh(i), now); locked {
			t.Fatalf("locked after %d guesses", i)
		}
		l.fail(fresh(i), now)
	}
	if _, locked := l.lockedOut(fresh(WrongPasswordLimit), now); !locked {
		t.Fatal("guesses beyond maxKeys are never locked out")
	}
	if _, locked := l.lockedOut(limiterKey{website: "b", prefix: fresh(0).prefix}, now); locked {
		t.Fatal("the overflow lockout of one website holds for another")
	}
	// Once the window of the full keys is over, a new prefix gets its own key.
	later := now.Add(lockoutDuration)
	if _, locked := l.lockedOut(fresh(WrongPasswordLimit+1), later); locked {
		t.Fatal("still locked after the lockout")
	}
}
