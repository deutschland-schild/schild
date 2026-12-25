package allowlist

import (
	"context"
	"errors"
	"time"

	"github.com/deutschland-schild/schild/contract/allow"
	"github.com/deutschland-schild/schild/contract/author"
)

// WebsiteEntries are the own addresses of single websites. A portal sets them for the
// website of its customer.
type WebsiteEntries interface {
	// EntriesOfWebsite are those that have not expired.
	EntriesOfWebsite(ctx context.Context, website string) []WebsiteAllowlistEntry
	// CheckWebsiteEntry returns e as AddToWebsite takes it, or why it is refused.
	CheckWebsiteEntry(e WebsiteAllowlistEntry, now time.Time) (checked WebsiteAllowlistEntry, refusal string)
	// AddToWebsite stores e for e.Website and puts it in force. It returns
	// ErrWebsiteAllowlistFull when the website has the maximum.
	AddToWebsite(ctx context.Context, e WebsiteAllowlistEntry) (WebsiteAllowlistEntry, error)
	// RemoveFromWebsite removes an entry that a portal set. found is false for one the
	// website does not have, own for one that was set another way: it stays.
	RemoveFromWebsite(ctx context.Context, website, id string) (found, own bool, err error)
}

// WebsiteAllowlistEntry is an own IP of one website as stored (FEAT-04 §5, ADR-0009).
type WebsiteAllowlistEntry struct {
	ID         string       `json:"id"`
	Website    string       `json:"website"`
	IP         string       `json:"ip,omitempty"`
	CIDR       string       `json:"cidr,omitempty"`
	Host       string       `json:"host,omitempty"`
	Label      string       `json:"label"`
	Level      allow.Level  `json:"level"` // always NoBlock
	Expires    allow.Expiry `json:"expires"`
	CreatedAt  time.Time    `json:"created_at"`
	SetBy      author.Kind  `json:"set_by"` // integration | dashboard
	TokenID    string       `json:"token_id,omitempty"`
	TokenLabel string       `json:"token_label,omitempty"`
	Actor      string       `json:"actor,omitempty"`
}

// ErrWebsiteAllowlistFull: the website has contract/integration.MaxAllowlistPerWebsite.
var ErrWebsiteAllowlistFull = errors.New("website holds the maximum number of own IPs")
