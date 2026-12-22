package caddyplugin

import (
	"context"
	"log/slog"
	"sync/atomic"
)

// logTarget is where the running state logs: the logger of the newest config
// that uses it. The state outlives a config, and with it a logger.
type logTarget struct{ h atomic.Pointer[slog.Handler] }

func (t *logTarget) set(l *slog.Logger) {
	h := l.Handler()
	t.h.Store(&h)
}

func (t *logTarget) logger() *slog.Logger { return slog.New(&logHandler{target: t}) }

// logHandler sends records to the target of the moment. with repeats the
// With and WithGroup calls that made this handler, on whatever the target is.
type logHandler struct {
	target *logTarget
	with   []func(slog.Handler) slog.Handler
	last   atomic.Pointer[derivedHandler]
}

// derivedHandler is the target from, after with.
type derivedHandler struct {
	from *slog.Handler
	h    slog.Handler
}

func (l *logHandler) current() slog.Handler {
	from := l.target.h.Load()
	if d := l.last.Load(); d != nil && d.from == from {
		return d.h
	}
	h := *from
	for _, f := range l.with {
		h = f(h)
	}
	l.last.Store(&derivedHandler{from: from, h: h})
	return h
}

func (l *logHandler) derive(f func(slog.Handler) slog.Handler) slog.Handler {
	return &logHandler{target: l.target, with: append(l.with[:len(l.with):len(l.with)], f)}
}

func (l *logHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return l.current().Enabled(ctx, level)
}

func (l *logHandler) Handle(ctx context.Context, r slog.Record) error {
	return l.current().Handle(ctx, r)
}

func (l *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return l.derive(func(h slog.Handler) slog.Handler { return h.WithAttrs(attrs) })
}

func (l *logHandler) WithGroup(name string) slog.Handler {
	return l.derive(func(h slog.Handler) slog.Handler { return h.WithGroup(name) })
}
