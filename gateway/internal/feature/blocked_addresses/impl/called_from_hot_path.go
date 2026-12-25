package impl

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/lib/blockpage"
)

func (l *BlockedAddressesState) AnswerBlockedAddress(_ *http.Request, facts hot_path.RequestFacts) hot_path.StageResult {
	sources := l.match(facts.Website, facts.Client, facts.Start)
	if sources == nil {
		return hot_path.StageResult{}
	}
	start := facts.Start
	return hot_path.StageResult{Outcome: hot_path.Answered, Sources: sources, Write: func(w http.ResponseWriter, r *http.Request) int {
		blockpage.Write(w, r, http.StatusForbidden, decisions.Incident{}, start)
		return http.StatusForbidden
	}}
}

// match names the first block of website that covers client at that time, as the sources of a
// decision have it ("website_block:<id>"); nil for none.
func (l *BlockedAddressesState) match(website string, client netip.Addr, at time.Time) (sources []decisions.Source) {
	list := l.inForce.Load().byWebsite[website]
	if len(list) == 0 || !client.IsValid() {
		return nil
	}
	client = client.Unmap()
	for _, b := range list {
		if !b.Expired(at) && b.prefix.Contains(client) {
			return b.sources
		}
	}
	return nil
}
