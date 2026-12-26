package host_commands

import "context"

// Caller is who runs a command of the host, and which one.
type Caller struct {
	Operation string // Operation.Audit, empty for a command without one
	HostUser  string // the account on the host, as the command says it
}

type callerKey struct{}

// WithCaller returns a context for the handler of a command. What the handler changes finds
// its caller there, such as for the audit log.
func WithCaller(ctx context.Context, caller Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, caller)
}

// CallerOf returns the caller of a command, false when no command runs.
func CallerOf(ctx context.Context) (caller Caller, ok bool) {
	caller, ok = ctx.Value(callerKey{}).(Caller)
	return caller, ok
}
