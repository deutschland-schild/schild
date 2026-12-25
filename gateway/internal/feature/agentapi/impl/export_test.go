package impl

import (
	"context"
	"net/http"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// What the tests in package impl_test need of the inside.

type AgentSettings = agentSettings

// SetStreamCheck shortens how often an open stream re-checks its token.
func SetStreamCheck(s *AgentAPIService, d time.Duration) { s.streamCheck = d }

// WriteOf returns whether the API takes r for a write, and for which operation.
func WriteOf(s *AgentAPIService, r *http.Request) (writes bool, op string) {
	s.prepareRoutes()
	return s.isWriteCall(r), s.writes.op(r)
}

// Flush writes the calls that wait for the call log.
func (s *AgentAPIService) Flush(ctx context.Context) {
	var batch []store.AgentCall
	for {
		select {
		case c := <-s.calls:
			batch = append(batch, c)
		default:
			batch = append(batch, s.takeRefused(true)...)
			if len(batch) > 0 {
				_ = s.store.LogAgentCalls(ctx, batch)
			}
			return
		}
	}
}

// What the tests of `schild token` need.
var (
	RunToken = runToken
)
