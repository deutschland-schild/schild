//go:build !release

package humanchecktest

import (
	"github.com/deutschland-schild/schild/gateway/feature/humancheck/internal"
)

// WebsiteHumanCheck is the check of a website as the dashboard API answers.
type WebsiteHumanCheck = internal.WebsiteHumanCheck

// HumanCheckStoreKey is the row of schild.db with the keys and policies.
const HumanCheckStoreKey = internal.StoreKey

// KeysLookNS is how often the age of the keys is looked at, in nanoseconds: 0 is hourly, -1 never.
var KeysLookNS = &internal.KeysLookNS
