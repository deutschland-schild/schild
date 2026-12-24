package for_hot_path

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/internal/feature/blocked_addresses"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
)

type blockedAddressesStage struct {
	addresses blocked_addresses.CalledFromHotPath
}

func NewBlockedAddressesStage(addresses blocked_addresses.CalledFromHotPath) hot_path.BlockedAddressesStage {
	return &blockedAddressesStage{addresses: addresses}
}

func (s *blockedAddressesStage) Answer(_ *http.Request, facts hot_path.RequestFacts) hot_path.StageResult {
	sources := s.addresses.Match(facts.Website, facts.Client, facts.Start)
	if sources == nil {
		return hot_path.StageResult{}
	}
	start := facts.Start
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: sources, Write: func(w http.ResponseWriter, r *http.Request) int {
		blockpage.Write(w, r, http.StatusForbidden, "", start)
		return http.StatusForbidden
	}}
}
