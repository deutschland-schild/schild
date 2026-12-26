//go:build !release

package accesslocktest

import (
	"github.com/deutschland-schild/schild/gateway/feature/accesslock/impl"
)

// AccessLockService is the service of the module.
type AccessLockService = impl.AccessLockService

// WebsiteAccess is the lock and the maintenance mode of a website, as the dashboard API answers.
type WebsiteAccess = impl.WebsiteAccess

// LockCommand is `schild lock`.
var LockCommand = impl.LockCommand

// AccessLocksStoreKey is the row of schild.db with the protections.
const AccessLocksStoreKey = impl.StoreKey
