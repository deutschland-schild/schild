package bots

import (
	"hash/maphash"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/bots"
)

// uaCache remembers what recent user agents matched. The gate asks for the same
// one several times in a request, and a match costs far more than the hash of
// the key.
//
// The table is direct-mapped and of a fixed size (32 KiB). Each slot is one
// atomic word, so nobody waits: a 40-bit tag of the hash, a valid bit, the
// category and the id. A race only costs a new match. The hash is keyed, so
// nobody can choose a user agent that gets the answer of another.
type uaCache struct {
	seed  maphash.Seed
	slots [uaSlots]atomic.Uint64
}

const (
	uaSlots    = 4096
	uaValid    = 1 << 20
	uaCategory = 16 // the category lies above the id, in 4 bits
)

func (c *uaCache) get(ua string, match func(ua string) (id uint16, category int)) (id uint16, category int) {
	if len(ua) > bots.MaxUABytes {
		ua = ua[:bots.MaxUABytes]
	}
	h := maphash.String(c.seed, ua)
	slot, tag := &c.slots[h%uaSlots], h>>24<<24
	if v := slot.Load(); v&uaValid != 0 && v>>24<<24 == tag {
		return uint16(v), int(v >> uaCategory & 15)
	}
	id, category = match(ua)
	slot.Store(tag | uaValid | uint64(category)<<uaCategory | uint64(id))
	return id, category
}
