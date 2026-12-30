//go:build release

package internal

// A release build has no test hooks in the data exchange
// (data_hooks.go).
type dataHooks struct{}

func (dataHooks) initHooks()          {}
func (dataHooks) asBuildBefore() bool { return false }
func (dataHooks) countAsk()           {}
func (dataHooks) countAuditAsk()      {}
