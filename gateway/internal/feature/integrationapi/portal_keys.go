package integrationapi

import (
	"context"
	"errors"

	"github.com/deutschland-schild/schild/gateway/internal/feature/integrationapi/portal_api_keys"
)

// PortalKeys are the keys of the portals, for those who change what a key may do on a
// website. A change and its audit entry are one transaction: when the entry cannot be
// written, the change is not made.
type PortalKeys interface {
	PortalKeys(ctx context.Context) ([]portal_api_keys.Key, error)
	// SetRights gives a key rights of its own for a website it covers, in place of those it
	// has for every website. It returns ErrNoSuchKey or ErrWebsiteNotCovered.
	SetRights(ctx context.Context, keyID, website string, capabilities []string) (*portal_api_keys.Key, error)
	// ResetRights takes the own rights for a website away. It returns ErrNoSuchKey.
	ResetRights(ctx context.Context, keyID, website string) (*portal_api_keys.Key, error)
	// SetDataFrom says since when a website shows its data to a portal: "now", a time as
	// RFC 3339, or all of it with "none" or "". It returns the time as stored, "" for all,
	// or ErrInvalidDataFrom.
	SetDataFrom(ctx context.Context, website, from string) (stored string, err error)
}

var (
	ErrNoSuchKey         = errors.New("no such portal key")
	ErrWebsiteNotCovered = errors.New("the portal key does not cover the website")
	ErrInvalidDataFrom   = errors.New("not now, a time as RFC 3339, or empty")
)
