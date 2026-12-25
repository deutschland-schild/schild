package impl

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs"
)

// GroupJobs looks at the keys every hour and rotates them when they are older
// than a day.
func (s *HumanCheckService) GroupJobs() []jobs.GroupJob {
	return []jobs.GroupJob{{Name: keyRotationJob,
		Schedule: func() jobs.Schedule {
			d := lookAtKeysEvery()
			if d <= 0 {
				return jobs.Schedule{}
			}
			return jobs.Schedule{Every: d, Grace: 10 * time.Minute}
		},
		Run: func(ctx context.Context, _ *jobs.Run) error { return s.rotateKeys(ctx) }}}
}

// rotateKeys gives the browser check new keys when the ones in use are older
// than a day. In a group one node does it for all: the keys travel with the
// settings, the keys before stay valid next to the new ones, so no visitor is
// asked again because of a rotation.
func (s *HumanCheckService) rotateKeys(ctx context.Context) error {
	s.changeLock.Lock()
	defer s.changeLock.Unlock()
	now := time.Now().UTC()
	current := s.Current()
	if now.Sub(current.KeysRotatedAt) < keyRotationInterval {
		return nil
	}
	next := current.clone()
	next.rotateKeys(now)
	if err := s.storeAndPutInForce(ctx, next, nil); err != nil {
		return err
	}
	s.core.Log.Info("browser check: keys rotated for the group")
	return nil
}

func lookAtKeysEvery() time.Duration {
	switch ns := KeysLookNS.Load(); {
	case ns < 0:
		return 0
	case ns > 0:
		return time.Duration(ns)
	default:
		return time.Hour
	}
}
