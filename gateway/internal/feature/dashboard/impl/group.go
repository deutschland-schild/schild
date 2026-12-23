package impl

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

// The group of gateways in the dashboard (ADR-0010, contracts/
// cluster.md): the mode this gateway runs in. The server only passes on
// what the running node knows (cluster.Group); a single gateway needs
// nothing of the group for its answer.

// maxErasureNodes bounds each list of ErasureNodes.
const maxErasureNodes = 16

func boundedNodes(e *cluster.ErasureNodes) *cluster.ErasureNodes {
	if e == nil {
		return nil
	}
	cut := func(xs []string) []string {
		if xs == nil {
			return []string{}
		}
		return xs[:min(len(xs), maxErasureNodes)]
	}
	return &cluster.ErasureNodes{Reached: cut(e.Reached), Open: cut(e.Open)}
}

func (s *DashboardService) getGroupStatus(w http.ResponseWriter, r *http.Request) {
	group := cluster.Of(s.core)
	if group == nil {
		writeJSON(w, http.StatusOK, cluster.GroupStatus{Mode: "single"})
		return
	}
	writeJSON(w, http.StatusOK, group.Status())
}
