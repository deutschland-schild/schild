package for_hot_path

import (
	"net/netip"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/feature/allowlist"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

type allowlistStage struct {
	allowlist allowlist.CalledFromHotPath
}

// NewAllowlistStage looks for the client of every request among the own addresses.
func NewAllowlistStage(allowlist allowlist.CalledFromHotPath) hot_path.AllowlistStage {
	return &allowlistStage{allowlist: allowlist}
}

func (s *allowlistStage) Lookup(client netip.Addr, website string, at time.Time) (facts hot_path.AllowlistFacts) {
	facts.Level, facts.OfWebsite = s.allowlist.Allowed(client, website, at)
	return facts
}
