package impl

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/core/ratelog"
	"github.com/deutschland-schild/schild/gateway/internal/core/store"
)

// refusedCalls counts the 429 answers per token and minute. Each is one row of
// the call log.
type refusedCalls struct {
	mu    sync.Mutex
	count map[refusedMinute]int
}

type refusedMinute struct {
	token  string
	minute int64
}

func (s *AgentAPIService) logCall(c store.AgentCall) {
	if c.Op == "" {
		c.Op = "unknown"
	}
	select {
	case s.calls <- c:
	default: // the log never blocks a call
	}
}

// countRefused aggregates a refused call (429) of a token: at most one
// call log row per token and minute, however many calls were refused.
func (s *AgentAPIService) countRefused(tokenID string) {
	minute := s.now().Unix() / 60
	s.refusedCalls.mu.Lock()
	defer s.refusedCalls.mu.Unlock()
	if s.refusedCalls.count == nil {
		s.refusedCalls.count = map[refusedMinute]int{}
	}
	s.refusedCalls.count[refusedMinute{tokenID, minute}]++
}

// takeRefused returns the aggregated refusals of finished minutes (all with
// all set) as call log rows.
func (s *AgentAPIService) takeRefused(all bool) []store.AgentCall {
	thisMinute := s.now().Unix() / 60
	s.refusedCalls.mu.Lock()
	defer s.refusedCalls.mu.Unlock()
	var rows []store.AgentCall
	for refused, count := range s.refusedCalls.count {
		if !all && refused.minute >= thisMinute {
			continue
		}
		rows = append(rows, store.AgentCall{TokenID: refused.token, Time: time.Unix(refused.minute*60, 0).UTC(), Op: "rate_limited", Status: http.StatusTooManyRequests, Count: count})
		delete(s.refusedCalls.count, refused)
	}
	return rows
}

// writeCallLog writes the call log and prunes it (agent_api.log_days).
func (s *AgentAPIService) writeCallLog(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	var batch []store.AgentCall
	flush := func() {
		batch = append(batch, s.takeRefused(ctx.Err() != nil)...)
		if len(batch) == 0 {
			return
		}
		if err := s.store.LogAgentCalls(context.Background(), batch); err != nil {
			ratelog.Warn(s.log, "agent API call log", "err", err)
		}
		batch = batch[:0]
	}
	_ = s.store.PruneAgentCalls(ctx, s.now().Add(-time.Duration(s.cfg().AgentAPI.LogDays)*24*time.Hour))
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case c := <-s.calls:
					batch = append(batch, c)
				default:
					flush()
					return
				}
			}
		case c := <-s.calls:
			batch = append(batch, c)
			if len(batch) >= 100 {
				flush()
			}
		case <-t.C:
			flush()
		case <-prune.C:
			_ = s.store.PruneAgentCalls(ctx, s.now().Add(-time.Duration(s.cfg().AgentAPI.LogDays)*24*time.Hour))
		}
	}
}
