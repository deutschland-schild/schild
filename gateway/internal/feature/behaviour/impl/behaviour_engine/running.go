package behaviour_engine

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	"slices"
	"strings"
)

// RunningBlocks returns every block that runs at the engine's now, from the
// block table and the kept blocks over 24 h, newest first.
func (e *EngineState) RunningBlocks() []behaviour.Block {
	now := e.now().UnixNano()
	seen := map[Key]bool{}
	var out []behaviour.Block
	e.blocks.sweep(func(k Key, b *blockState) bool {
		if b.until > now {
			out = append(out, b.block(k))
			seen[k] = true
		}
		return false
	})
	if e.long.n.Load() > 0 {
		e.long.mu.Lock()
		for k, lb := range e.long.m {
			if !seen[k] && lb.until > now {
				out = append(out, lb.block(k))
			}
		}
		e.long.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b behaviour.Block) int {
		if c := b.Since.Compare(a.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Key.String(), b.Key.String())
	})
	return out
}
