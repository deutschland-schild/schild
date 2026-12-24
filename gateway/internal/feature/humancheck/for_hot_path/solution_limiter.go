package for_hot_path

import (
	"sync"
	"time"
)

// SolutionLimiter lets a solution count once, and an address prefix make 30 attempts a
// minute.
type SolutionLimiter struct {
	spentSaltsLock sync.Mutex
	spentSalts     map[string]int64 // salt -> exp unix

	attemptsLock sync.Mutex
	attempts     map[string][]time.Time // by address prefix
}

const (
	maxSpentSalts           = 65536
	maxPrefixesWithAttempts = 16384
	attemptsWindow          = time.Minute
	maxAttemptsPerWindow    = 30
)

// NewSolutionLimiter is for all configs of a gateway: with a new one, every solution counts
// again.
func NewSolutionLimiter() *SolutionLimiter {
	return &SolutionLimiter{spentSalts: map[string]int64{}, attempts: map[string][]time.Time{}}
}

// markSaltSpent returns false for a salt that is spent already.
func (l *SolutionLimiter) markSaltSpent(salt string, exp int64, now time.Time) bool {
	l.spentSaltsLock.Lock()
	defer l.spentSaltsLock.Unlock()
	nowUnix := now.Unix()
	if spentUntil, ok := l.spentSalts[salt]; ok && spentUntil >= nowUnix {
		return false
	}
	if len(l.spentSalts) >= maxSpentSalts {
		for other, otherExp := range l.spentSalts {
			if otherExp < nowUnix {
				delete(l.spentSalts, other)
			}
		}
		if len(l.spentSalts) >= maxSpentSalts {
			// Bounded memory: evict arbitrary expired/oldest entries rather than grow unbounded.
			for other := range l.spentSalts {
				delete(l.spentSalts, other)
				if len(l.spentSalts) < maxSpentSalts/2 {
					break
				}
			}
		}
	}
	l.spentSalts[salt] = exp
	return true
}

func (l *SolutionLimiter) allowAttempt(key string, now time.Time) bool {
	l.attemptsLock.Lock()
	defer l.attemptsLock.Unlock()
	windowStart := now.Add(-attemptsWindow)
	if len(l.attempts) >= maxPrefixesWithAttempts {
		for other, times := range l.attempts {
			if len(times) == 0 || times[len(times)-1].Before(windowStart) {
				delete(l.attempts, other)
			}
		}
	}
	before := l.attempts[key]
	inWindow := before[:0]
	for _, t := range before {
		if t.After(windowStart) {
			inWindow = append(inWindow, t)
		}
	}
	if len(inWindow) >= maxAttemptsPerWindow {
		l.attempts[key] = inWindow
		return false
	}
	l.attempts[key] = append(inWindow, now)
	return true
}
