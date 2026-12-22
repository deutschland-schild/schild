package impl

import "time"

// SetStreamCheck shortens how often an open stream re-checks its token
// (external tests).
func SetStreamCheck(s *AgentAPIService, d time.Duration) { s.streamCheck = d }
