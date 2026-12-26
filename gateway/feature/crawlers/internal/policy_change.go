package internal

import (
	"github.com/deutschland-schild/schild/contract/author"
)

// PolicyChange is who changes a policy and why. Preset is the preset it came from, "" for none.
type PolicyChange struct {
	Preset                    string
	Actor                     author.Kind
	User, TokenID, TokenLabel string
	Reason                    string
}
