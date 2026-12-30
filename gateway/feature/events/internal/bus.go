package internal

import "sync"

// bus signals committed batches. Subscribers read in database order, so
// concurrent commits may notify in either order and slow readers need one bit.
type bus struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

func newBus() *bus { return &bus{subs: make(map[chan struct{}]struct{})} }

// Subscribe returns a coalescing notification channel and its cleanup.
func (b *bus) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() { b.mu.Lock(); delete(b.subs, ch); b.mu.Unlock() }
}

func (b *bus) Notify() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
