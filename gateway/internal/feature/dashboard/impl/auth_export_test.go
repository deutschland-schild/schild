package impl

import "time"

// SetStreamCheck shortens the keep-alive and session check of the event
// stream for the external tests.
func SetStreamCheck(s *DashboardService, d time.Duration) { s.streamCheck = d }
