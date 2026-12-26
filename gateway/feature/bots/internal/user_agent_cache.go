package internal

import (
	"hash/maphash"
	"sync/atomic"

	"github.com/deutschland-schild/schild/contract/bots"
)

// userAgentCache remembers what recent user agents matched. The gate asks for the same one
// several times in a request, and a match costs far more than the hash of the key.
//
// The table is direct-mapped and of a fixed size (32 KiB). Each slot is one atomic word, so
// nobody waits: a 40-bit tag of the hash, a valid bit, the category and the id. A race only
// costs a new match. The hash is keyed, so nobody can choose a user agent that gets the
// answer of another.
type userAgentCache struct {
	seed  maphash.Seed
	slots [userAgentSlots]atomic.Uint64
}

const (
	userAgentSlots    = 4096
	slotValid         = 1 << 20
	slotCategoryShift = 16 // the category lies above the id, in 4 bits
)

func (c *userAgentCache) get(userAgent string, match func(userAgent string) (id uint16, category int)) (id uint16, category int) {
	if len(userAgent) > bots.MaxUABytes {
		userAgent = userAgent[:bots.MaxUABytes]
	}
	hash := maphash.String(c.seed, userAgent)
	slot, tag := &c.slots[hash%userAgentSlots], hash>>24<<24
	if stored := slot.Load(); stored&slotValid != 0 && stored>>24<<24 == tag {
		return uint16(stored), int(stored >> slotCategoryShift & 15)
	}
	id, category = match(userAgent)
	slot.Store(tag | slotValid | uint64(category)<<slotCategoryShift | uint64(id))
	return id, category
}
