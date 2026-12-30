package cluster

import (
	"context"
	"net/netip"
)

// ForgetsErasedClients is a module that holds something of clients in memory or in files of
// its own. When another gateway erased a client (Art. 17 GDPR), the group deletes what
// schild.db has of it, and then tells each of these modules.
type ForgetsErasedClients interface {
	// ForgetErasedClient lets go of what the module still holds of client. The group logs an
	// error, and goes on with the next module.
	ForgetErasedClient(ctx context.Context, client netip.Addr) error
}
