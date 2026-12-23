//go:build !release

package core

import "net/netip"

// What the tests ask the module schild.behaviour through hooks a release build
// does not have.

// FlushBlocks waits until every kept block that is queued is written.
func (gw *Gateway) FlushBlocks() { gw.behaviour().FlushBlocks() }

// SetGroupBlocksMax sets how many running blocks this node holds before it
// hands no further block to its group.
func (gw *Gateway) SetGroupBlocksMax(n int64) { gw.behaviour().SetGroupBlocksMax(n) }

// GroupBlocked is the incident of the block of ip that runs on this node,
// read while no change of the node's blocks is under way.
func (gw *Gateway) GroupBlocked(ip netip.Addr) string { return gw.behaviour().GroupBlocked(ip) }

// BlockHeld reports whether the group holds a block of the incident.
func (gw *Gateway) BlockHeld(incident string) bool { return gw.behaviour().BlockHeld(incident) }

// IncidentKnown reports whether the node would draw another number than
// this one for a new block.
func (gw *Gateway) IncidentKnown(incident string) bool { return gw.behaviour().IncidentKnown(incident) }
