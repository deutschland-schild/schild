package modules

// ForMonitoring is what the monitoring reads of the gate and the store. TEMPORARY:
// until the evaluation slots and the size limit of schild.db belong to modules.
type ForMonitoring struct {
	// EvalSlots are the WAF evaluations that run and how many may.
	EvalSlots func() (used, most int64)
	// StoreCapUnreachable: schild.db stays above retention.max_size_mb although
	// everything that may go is gone.
	StoreCapUnreachable func() bool
}
