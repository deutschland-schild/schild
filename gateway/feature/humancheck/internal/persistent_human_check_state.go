package internal

import (
	"crypto/rand"
	"time"

	"github.com/deutschland-schild/schild/contract/author"
	hc "github.com/deutschland-schild/schild/contract/humancheck"
)

// PersistentHumanCheckState is what lies in schild.db: the keys, the prefix of the
// addresses and the policies by website id. The gateway reads it once, at its start, and
// keeps a copy in memory for the hot path. A change is written to schild.db first, then it
// replaces the copy: a value in use is never changed, clone it.
type PersistentHumanCheckState struct {
	HumanCheckKeys
	KeysRotatedAt time.Time                          `json:"keys_rotated_at"`
	Entries       map[string]*StoredHumanCheckPolicy `json:"entries"`
}

// StoredHumanCheckPolicy is the policy of one website, and who set it.
type StoredHumanCheckPolicy struct {
	Policy    hc.Policy   `json:"policy"`
	UpdatedAt time.Time   `json:"updated_at"`
	Actor     author.Kind `json:"actor"` // dashboard | agent | cli
	User      string      `json:"user,omitempty"`
}

// HumanCheckKeys sign the tasks and the cookies. The keys before stay valid next to them.
type HumanCheckKeys struct {
	// Prefix begins the addresses of the check.
	Prefix           string `json:"prefix"`
	PrevPrefix       string `json:"prev_prefix,omitempty"`
	ChallengeKey     []byte `json:"challenge_key"`
	PrevChallengeKey []byte `json:"prev_challenge_key,omitempty"`
	ClearanceKey     []byte `json:"clearance_key"`
	PrevClearanceKey []byte `json:"prev_clearance_key,omitempty"`
}

// StoreKey is the row of schild.db.
const StoreKey = "human_check_v1"

const keyRotationInterval = 24 * time.Hour

// NewPersistentHumanCheckState has new random keys, a random prefix and no policy.
func NewPersistentHumanCheckState(now time.Time) *PersistentHumanCheckState {
	challengeKey := make([]byte, hc.KeyLen)
	clearanceKey := make([]byte, hc.KeyLen)
	_, _ = rand.Read(challengeKey)
	_, _ = rand.Read(clearanceKey)
	return &PersistentHumanCheckState{
		HumanCheckKeys: HumanCheckKeys{Prefix: hc.NewPrefix(), ChallengeKey: challengeKey, ClearanceKey: clearanceKey},
		KeysRotatedAt:  now.UTC(),
		Entries:        map[string]*StoredHumanCheckPolicy{},
	}
}

// clone copies s deep enough to change Entries.
func (s *PersistentHumanCheckState) clone() *PersistentHumanCheckState {
	copied := &PersistentHumanCheckState{
		HumanCheckKeys: HumanCheckKeys{
			Prefix:           s.Prefix,
			PrevPrefix:       s.PrevPrefix,
			ChallengeKey:     append([]byte(nil), s.ChallengeKey...),
			PrevChallengeKey: append([]byte(nil), s.PrevChallengeKey...),
			ClearanceKey:     append([]byte(nil), s.ClearanceKey...),
			PrevClearanceKey: append([]byte(nil), s.PrevClearanceKey...),
		},
		KeysRotatedAt: s.KeysRotatedAt,
		Entries:       make(map[string]*StoredHumanCheckPolicy, len(s.Entries)),
	}
	for website, policy := range s.Entries {
		copiedPolicy := *policy
		if len(policy.Policy.Except) > 0 {
			copiedPolicy.Policy.Except = append([]string(nil), policy.Policy.Except...)
		}
		copied.Entries[website] = &copiedPolicy
	}
	return copied
}

// rotateKeys keeps the keys before valid, for tasks a browser works on and for the cookies
// of those who passed.
func (s *PersistentHumanCheckState) rotateKeys(now time.Time) {
	challengeKey := make([]byte, hc.KeyLen)
	clearanceKey := make([]byte, hc.KeyLen)
	_, _ = rand.Read(challengeKey)
	_, _ = rand.Read(clearanceKey)
	s.PrevChallengeKey = s.ChallengeKey
	s.ChallengeKey = challengeKey
	s.PrevClearanceKey = s.ClearanceKey
	s.ClearanceKey = clearanceKey
	s.KeysRotatedAt = now.UTC()
}
