package impl

import "net/http"

// WriteOf returns whether the API takes r for a write, and for which operation
// (external tests).
func WriteOf(s *AgentAPIService, r *http.Request) (writes bool, op string) {
	s.init()
	return s.isWriteCall(r), s.writes.op(r)
}
