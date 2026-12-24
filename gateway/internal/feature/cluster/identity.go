package cluster

import "strings"

// Identity is who this gateway is in its group. It is the same through every reload, and
// empty for a gateway that runs alone.
type Identity struct {
	Name   string // of this gateway in its group
	NodeID string
	// HashKey keys the hashes the gateways compare with each other. nil: this gateway has
	// none, and counts alone.
	HashKey *[16]byte
}

func (i Identity) InGroup() bool { return i.NodeID != "" }

// NameInEvents is the name that events and audit entries of this gateway carry: nodeName
// (node_name in schild.yaml), and in a group Name with the start of the node id. The gateways
// tell their own events from those of the others by it, and a deployment often gives every
// gateway the same node_name.
func (i Identity) NameInEvents(nodeName string) string {
	if !i.InGroup() {
		return nodeName
	}
	name := i.Name
	if len(name) > 48 {
		name = name[:48]
	}
	return name + "." + strings.TrimPrefix(i.NodeID, "n-")[:12]
}
