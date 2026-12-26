// Package released_clientstest is what the tests of others need of the released clients
// (CODING_GUIDELINES.md, section 8). TEST ONLY.
package released_clientstest

import (
	"github.com/deutschland-schild/schild/gateway/feature/released_clients/impl"
)

// ReleasedClientsState holds the released clients, and outlives a reload.
type ReleasedClientsState = impl.ReleasedClientsState

// NewReleasedClientsState has no client yet.
func NewReleasedClientsState() *ReleasedClientsState {
	return impl.NewReleasedClientsState()
}
