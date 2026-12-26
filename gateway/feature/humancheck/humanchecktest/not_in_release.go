//go:build !release

package humanchecktest

import (
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/impl"
)

// WebsiteHumanCheck is the check of a website as the dashboard API answers.
type WebsiteHumanCheck = impl.WebsiteHumanCheck

// HumanCheckStoreKey is the row of schild.db with the keys and policies.
const HumanCheckStoreKey = impl.StoreKey

// KeysLookNS is how often the age of the keys is looked at, in nanoseconds: 0 is every hour, less than 0 is never.
var KeysLookNS = &impl.KeysLookNS
