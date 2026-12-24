package cluster

import (
	"strings"
	"testing"
)

// The events of a node of a group carry its name in the group, with the
// start of its node id; a single gateway carries node_name.
func TestEventSourceNamesTheMember(t *testing.T) {
	who := Identity{Name: "web-3"}
	if got := who.NameInEvents("schild"); got != "schild" {
		t.Errorf("a single gateway: %q", got)
	}
	who.NodeID = "n-0123456789abcdef0123456789abcdef"
	if got := who.NameInEvents("schild"); got != "web-3.0123456789ab" {
		t.Errorf("a node named web-3: %q", got)
	}
	who.Name = strings.Repeat("x", 60)
	if got := who.NameInEvents("schild"); len(got) != 48+1+12 {
		t.Errorf("a long name is not cut: %q", got)
	}
}
