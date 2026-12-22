package dashboard

import (
	"time"

	"github.com/deutschland-schild/schild/contract/access"
)

// The access lock (FEAT-09) is reached through these consumer-side DTOs:
// internal/app converts the gateway's access lock entries here, so the
// dashboard does not import internal/feature/accesslock.

// AccessEntry is the access protection of one website as the API shows it.
type AccessEntry struct {
	Protection access.Protection
	UpdatedAt  time.Time
	Actor      string
}

// AccessMaintenance is the maintenance mode of one website (FEAT-09).
type AccessMaintenance struct {
	Message   string
	UpdatedAt time.Time
	Actor     string
}
