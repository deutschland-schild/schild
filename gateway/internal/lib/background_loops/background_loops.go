// Package background_loops runs work in the background that must not end unseen. A loop
// that panics is logged and starts again: rule updates, geo downloads and the clean-up read
// data from outside, and none of them may take the proxy down, nor stop for good without a
// trace.
//
// Who starts a loop holds the BackgroundLoops it runs in, and ends it. There is no list of
// all loops of a gateway: a module ends its own in Stop, so they end in the order of the
// modules.
package background_loops

import (
	"context"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

// BackgroundLoops are the loops of one owner. The zero value works.
type BackgroundLoops struct {
	Log *slog.Logger // nil: slog.Default

	lock    sync.Mutex
	running []*backgroundLoop
}

type backgroundLoop struct {
	name   string
	cancel context.CancelFunc
	ended  chan struct{}
}

// restartAfter is the pause before a crashed loop starts again (a variable for tests).
var restartAfter = time.Minute

// Start runs f in a goroutine of its own until ctx ends. stop ends this loop alone, and
// waits for it. When f panics, it starts again after a pause. When f returns, the loop has
// ended.
func (l *BackgroundLoops) Start(ctx context.Context, name string, f func(ctx context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	loop := &backgroundLoop{name: name, cancel: cancel, ended: make(chan struct{})}
	l.lock.Lock()
	l.running = append(l.running, loop)
	l.lock.Unlock()
	go func() {
		defer l.forget(loop)
		for l.panics(ctx, name, f) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(restartAfter):
			}
		}
	}()
	return loop.stop
}

// Stop ends all loops and waits for them.
func (l *BackgroundLoops) Stop() {
	l.lock.Lock()
	running := slices.Clone(l.running)
	l.lock.Unlock()
	for _, loop := range running {
		loop.cancel()
	}
	for _, loop := range running {
		<-loop.ended
	}
}

// Wait waits until no loop runs any more, at most atMost, and returns the names of those
// that still do. It ends none: the caller ends their context first.
func (l *BackgroundLoops) Wait(atMost time.Duration) (stillRunning []string) {
	tooLong := time.NewTimer(atMost)
	defer tooLong.Stop()
	for {
		l.lock.Lock()
		if len(l.running) == 0 {
			l.lock.Unlock()
			return nil
		}
		next := l.running[0]
		l.lock.Unlock()
		select {
		case <-next.ended:
		case <-tooLong.C:
			return l.Running()
		}
	}
}

// Running are the names of the loops that run, in the order of their start.
func (l *BackgroundLoops) Running() []string {
	l.lock.Lock()
	defer l.lock.Unlock()
	var names []string
	for _, loop := range l.running {
		names = append(names, loop.name)
	}
	return names
}

// panics runs f once and reports whether it panicked.
func (l *BackgroundLoops) panics(ctx context.Context, name string, f func(context.Context)) (panicked bool) {
	defer func() {
		if p := recover(); p != nil {
			panicked = true
			log := l.Log
			if log == nil {
				log = slog.Default()
			}
			log.Error("background loop crashed, starts again in a minute (request handling is not affected)",
				"loop", name, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	f(ctx)
	return false
}

// forget comes before the end is told, so Wait never sees a loop twice.
func (l *BackgroundLoops) forget(loop *backgroundLoop) {
	loop.cancel()
	l.lock.Lock()
	l.running = slices.DeleteFunc(l.running, func(other *backgroundLoop) bool { return other == loop })
	l.lock.Unlock()
	close(loop.ended)
}

func (loop *backgroundLoop) stop() {
	loop.cancel()
	<-loop.ended
}
