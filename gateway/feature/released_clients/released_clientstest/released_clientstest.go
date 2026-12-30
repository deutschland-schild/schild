// Package released_clientstest is what the tests of others need of the released clients
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package released_clientstest

import (
	"github.com/deutschland-schild/schild/gateway/feature/released_clients/internal"
)

// ReleasedClientsState holds the released clients, and outlives a reload.
type ReleasedClientsState = internal.ReleasedClientsState

// NewReleasedClientsState has no client yet.
func NewReleasedClientsState() *ReleasedClientsState {
	return internal.NewReleasedClientsState()
}
