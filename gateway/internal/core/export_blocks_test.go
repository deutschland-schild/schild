//go:build !release

package core

import "net/netip"

// What the tests ask the module schild.behaviour through hooks a release build
// does not have.

// FlushBlocks waits until every kept block that is queued is written.
func (a *App) FlushBlocks() { a.behaviour().FlushBlocks() }

// SetGroupBlocksMax sets how many running blocks this node holds before it
// hands no further block to its group.
func (a *App) SetGroupBlocksMax(n int64) { a.behaviour().SetGroupBlocksMax(n) }

// GroupBlocked is the incident of the block of ip that runs on this node,
// read while no change of the node's blocks is under way.
func (a *App) GroupBlocked(ip netip.Addr) string { return a.behaviour().GroupBlocked(ip) }

// BlockHeld reports whether the group holds a block of the incident.
func (a *App) BlockHeld(incident string) bool { return a.behaviour().BlockHeld(incident) }

// IncidentKnown reports whether the node would draw another number than
// this one for a new block.
func (a *App) IncidentKnown(incident string) bool { return a.behaviour().IncidentKnown(incident) }
