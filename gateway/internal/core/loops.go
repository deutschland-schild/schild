package core

import (
	"context"
	"time"
)

// tick makes a loop of a periodic function: f every d until ctx ends.
func tick(d time.Duration, f func()) func(context.Context) {
	return func(ctx context.Context) { every(ctx, d, f) }
}
