package behaviour

import (
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
)

// Wave is a distributed attack that was detected (FEAT-06).
type Wave struct {
	ID, Detector, Host, Route, Response string
	Mode, Action, Reason                string
	Started, Until, Ended               time.Time
	EndReason                           string
	Senders, Count, Threshold, WindowS  int
	Baseline                            float64
	Fingerprint, FPKind                 string
	UserAgents                          int
	RequestSig                          string
	WAFRules                            []int
	// Stopped are the requests the response stopped.
	Stopped  int
	Incident decisions.Incident
}

// Active reports whether the response is enforced at t.
func (w *Wave) Active(t time.Time) bool {
	return w.Action == config.DistributedRespond && w.Ended.IsZero() && t.Before(w.Until)
}
