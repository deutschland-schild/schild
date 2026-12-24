package accesslock

import (
	"net/netip"
	"time"
)

// CalledFromHotPath is what runs with every request. for_hot_path calls it.
type CalledFromHotPath interface {
	// Lookup and MaintenanceOf are those of AccessLocks.
	Lookup(website string) *StoredAccessProtection
	MaintenanceOf(website string) *StoredMaintenance
	// SessionKey signs the session cookies.
	SessionKey() []byte

	// LoggedIn, LockedOut and CountLogin hear of an attempt to log in. prefix is that of
	// the client (/24, /48), and result is ok, wrong, locked_out or busy
	// (schild_access_logins_total). None of them waits for the database.
	LoggedIn(website string, prefix netip.Prefix, at time.Time)
	LockedOut(website string, prefix netip.Prefix, until time.Time)
	CountLogin(result string)
}
