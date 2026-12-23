package cluster

import (
	"net/netip"
	"time"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// SharesBlocks is the module with the blocks of clients as the group sees them:
// a block is a record of the class incident_blocks, and its end before its time
// a record of the class lifts.
type SharesBlocks interface {
	// JoinGroup brings the blocks here in line with the records of this gateway.
	// Before it nothing is shared; the connection to the others comes after it.
	JoinGroup()
	// RefuseBlock keeps the record of a block out of the store that is lifted or
	// whose client is erased. TakeBlock and TakeLift are told that a record of
	// another gateway is in it.
	RefuseBlock(rec *contract.Record) bool
	TakeBlock(rec *contract.Record)
	TakeLift(rec *contract.Record)
	// TakeAllBlocks takes every record that is in the store once more.
	TakeAllBlocks()
	// TakeErasure ends the blocks of a client from before its erasure.
	TakeErasure(client netip.Addr, rec *contract.Record)
	// GroupBlocks are the incidents of the blocks the group holds at now, to
	// compare them with the other gateways; the first of them is over at ends.
	GroupBlocks(now time.Time) (incidents []string, ends time.Time)
	// GroupBlockCount is how many this gateway holds.
	GroupBlockCount() int
}
