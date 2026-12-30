package internal

import (
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
)

// tokenLimit is what a token used in the last minute, and its calls that run.
type tokenLimit struct {
	mu       sync.Mutex
	window   []time.Time
	inFlight int
}

// admit applies requests_per_minute_per_token and max_concurrent_per_token of the token; nil
// release means refused (retry after seconds).
func (s *AgentAPIService) admit(token *store.AgentToken) (release func(), retry int) {
	cfg := s.apiConfig
	stored, _ := s.limits.LoadOrStore(token.ID, &tokenLimit{})
	limit := stored.(*tokenLimit)
	now := s.now()
	limit.mu.Lock()
	defer limit.mu.Unlock()
	cut := 0
	for cut < len(limit.window) && now.Sub(limit.window[cut]) >= time.Minute {
		cut++
	}
	limit.window = limit.window[cut:]
	if len(limit.window) >= cfg.RequestsPerMinutePerToken {
		wait := time.Minute - now.Sub(limit.window[0])
		return nil, max(1, int(wait.Seconds()+0.999))
	}
	if limit.inFlight >= cfg.MaxConcurrentPerToken {
		return nil, 1
	}
	limit.window = append(limit.window, now)
	limit.inFlight++
	return func() {
		limit.mu.Lock()
		limit.inFlight--
		limit.mu.Unlock()
	}, 0
}
