//go:build !release

package accesslocktest

import (
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/internal"
)

// AccessLockService is the service of the module.
type AccessLockService = internal.AccessLockService

// AccessLockChange is one change of the access lock of a website.
type AccessLockChange = internal.AccessLockChange

// WebsiteAccess is the lock and the maintenance mode of a website, as the dashboard API answers.
type WebsiteAccess = internal.WebsiteAccess

// LockCommand is `schild lock`.
var LockCommand = internal.LockCommand

// AccessLocksStoreKey is the row of schild.db with the protections.
const AccessLocksStoreKey = internal.StoreKey
