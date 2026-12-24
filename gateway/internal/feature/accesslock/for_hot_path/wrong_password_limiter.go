package for_hot_path

import (
	"net/netip"
	"sync"
	"time"
)

// wrongPasswordLimiter counts wrong guesses per website and address prefix, bounded in
// keys: when full, keys whose window and lockout ended go first; a new key
// beyond that shares one overflow key per website, for counting and for the
// lockout alike.
type wrongPasswordLimiter struct {
	lock  sync.Mutex
	byKey map[limiterKey]*wrongPasswordCount
}

type limiterKey struct {
	website string
	prefix  netip.Prefix
}

type wrongPasswordCount struct {
	count       int
	first       time.Time
	lockedUntil time.Time
}

// WrongPasswordLimit wrong guesses of one address prefix within wrongPasswordWindow lock
// that prefix out of the login of the website for lockoutDuration (FEAT-09).
const (
	WrongPasswordLimit  = 5
	wrongPasswordWindow = 15 * time.Minute
	lockoutDuration     = 15 * time.Minute
	maxLimiterKeys      = 16384
)

func newWrongPasswordLimiter() *wrongPasswordLimiter {
	return &wrongPasswordLimiter{byKey: map[limiterKey]*wrongPasswordCount{}}
}

func (l *wrongPasswordLimiter) lockedOut(key limiterKey, now time.Time) (time.Time, bool) {
	l.lock.Lock()
	defer l.lock.Unlock()
	wrong := l.byKey[l.slot(key, now)]
	if wrong != nil && wrong.lockedUntil.After(now) {
		return wrong.lockedUntil, true
	}
	return time.Time{}, false
}

// fail counts a wrong guess; newly is true when it started a lockout.
func (l *wrongPasswordLimiter) fail(key limiterKey, now time.Time) (time.Time, bool) {
	l.lock.Lock()
	defer l.lock.Unlock()
	key = l.slot(key, now)
	wrong := l.byKey[key]
	if wrong == nil || now.Sub(wrong.first) >= wrongPasswordWindow {
		wrong = &wrongPasswordCount{first: now}
		l.byKey[key] = wrong
	}
	wrong.count++
	if wrong.count >= WrongPasswordLimit && !wrong.lockedUntil.After(now) {
		wrong.lockedUntil = now.Add(lockoutDuration)
		wrong.count, wrong.first = 0, now
		return wrong.lockedUntil, true
	}
	return time.Time{}, false
}

// reset forgets the guesses of key after a login (a locked key never gets
// that far).
func (l *wrongPasswordLimiter) reset(key limiterKey) {
	l.lock.Lock()
	defer l.lock.Unlock()
	delete(l.byKey, key)
}

// slot returns the key to count and check under: lockedOut must ask the key
// fail counts under, or guesses beyond maxLimiterKeys would never lock anything.
// Called with lock held.
func (l *wrongPasswordLimiter) slot(key limiterKey, now time.Time) limiterKey {
	if _, ok := l.byKey[key]; ok || len(l.byKey) < maxLimiterKeys {
		return key
	}
	for other, wrong := range l.byKey {
		if now.Sub(wrong.first) >= wrongPasswordWindow && !wrong.lockedUntil.After(now) {
			delete(l.byKey, other)
		}
	}
	if len(l.byKey) < maxLimiterKeys {
		return key
	}
	return limiterKey{website: key.website}
}

// loginPrefix is the address prefix a login is counted and logged under: /24
// for IPv4, /48 for IPv6; the zero prefix for an unknown address.
func loginPrefix(ip netip.Addr) netip.Prefix {
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	prefix, _ := ip.Prefix(bits)
	return prefix
}
