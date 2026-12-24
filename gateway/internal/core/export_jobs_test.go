package core

import (
	"time"

	humancheck "github.com/deutschland-schild/schild/gateway/internal/feature/humancheck/impl"
)

// SetHumanCheckKeysLook changes how often the age of the browser check's
// keys is looked at, and returns how to undo it. A non-positive duration
// pauses the periodic check until restored or changed to a positive value.
func SetHumanCheckKeysLook(d time.Duration) (undo func()) {
	v := int64(d)
	if d <= 0 {
		v = -1
	}
	old := humancheck.KeysLookNS.Swap(v)
	return func() { humancheck.KeysLookNS.Store(old) }
}
