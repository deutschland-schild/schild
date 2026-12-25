package cluster

import (
	"net/netip"
	"testing"
	"time"
)

// TestWithoutTheModuleNothingIsRefused: a gateway without blocks and counts takes part in the
// group all the same. It keeps the records of the others, and waits for no counts.
func TestWithoutTheModuleNothingIsRefused(t *testing.T) {
	t.Parallel()
	if NoSharedBlocks.RefuseBlock(nil) {
		t.Error("a record of the group is refused")
	}
	if incidents, ends := NoSharedBlocks.GroupBlocks(time.Now()); len(incidents) != 0 || !ends.IsZero() {
		t.Errorf("blocks %v until %s", incidents, ends)
	}
	if NoSharedCounts.ShareCounts() {
		t.Error("the group waits for counts that nobody takes")
	}
	if page, next, err := NoSharedCounts.AllCounts(0); page != nil || next >= 0 || err != nil {
		t.Errorf("a page of counts: %s %d %v", page, next, err)
	}
	if err := NoSharedCounts.TakeAllCounts(nil, false, func(netip.Prefix) bool { return false }); err != nil {
		t.Error(err)
	}
	if NoSharedRequests.SharedRequests() != nil {
		t.Error("requests without a module that keeps them")
	}
}
