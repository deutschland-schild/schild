package blocked_addresses

import (
	"net/http"

	"github.com/deutschland-schild/schild/gateway/feature/hot_path"
)

// CalledFromHotPath is what runs with every request.
type CalledFromHotPath interface {
	// AnswerBlockedAddress refuses an address that somebody blocked by hand for the website.
	// The hot path does not ask for an own address.
	AnswerBlockedAddress(r *http.Request, facts hot_path.RequestFacts) hot_path.StageResult
}

// NoBlockedAddresses blocks no address. It stands for the module in a build without it.
var NoBlockedAddresses CalledFromHotPath = noBlockedAddresses{}

type noBlockedAddresses struct{}

func (noBlockedAddresses) AnswerBlockedAddress(*http.Request, hot_path.RequestFacts) hot_path.StageResult {
	return hot_path.StageResult{}
}

var _ CalledFromHotPath = noBlockedAddresses{}
