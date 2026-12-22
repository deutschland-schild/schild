package impl

import (
	"crypto/rand"
	"time"

	hc "github.com/deutschland-schild/schild/contract/humancheck"
)

// PersistentHumanCheckState is what lies in schild.db: the keys, the prefix of the
// addresses and the policies by website id. The gateway reads it once, at its start, and
// keeps a copy in memory for the gate. A change is written to schild.db first, then it
// replaces the copy: a value in use is never changed, clone it.
type PersistentHumanCheckState struct {
	Prefix           string                             `json:"prefix"`
	PrevPrefix       string                             `json:"prev_prefix,omitempty"`
	ChallengeKey     []byte                             `json:"challenge_key"`
	PrevChallengeKey []byte                             `json:"prev_challenge_key,omitempty"`
	ClearanceKey     []byte                             `json:"clearance_key"`
	PrevClearanceKey []byte                             `json:"prev_clearance_key,omitempty"`
	KeysRotatedAt    time.Time                          `json:"keys_rotated_at"`
	Entries          map[string]*StoredHumanCheckPolicy `json:"entries"`
}

// StoredHumanCheckPolicy is the policy of one website, and who set it.
type StoredHumanCheckPolicy struct {
	Policy    hc.Policy `json:"policy"`
	UpdatedAt time.Time `json:"updated_at"`
	Actor     string    `json:"actor"` // dashboard | agent | cli
	User      string    `json:"user,omitempty"`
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
		Prefix:        hc.NewPrefix(),
		ChallengeKey:  challengeKey,
		ClearanceKey:  clearanceKey,
		KeysRotatedAt: now.UTC(),
		Entries:       map[string]*StoredHumanCheckPolicy{},
	}
}

// clone copies s deep enough to change Entries.
func (s *PersistentHumanCheckState) clone() *PersistentHumanCheckState {
	copied := &PersistentHumanCheckState{
		Prefix:           s.Prefix,
		PrevPrefix:       s.PrevPrefix,
		ChallengeKey:     append([]byte(nil), s.ChallengeKey...),
		PrevChallengeKey: append([]byte(nil), s.PrevChallengeKey...),
		ClearanceKey:     append([]byte(nil), s.ClearanceKey...),
		PrevClearanceKey: append([]byte(nil), s.PrevClearanceKey...),
		KeysRotatedAt:    s.KeysRotatedAt,
		Entries:          make(map[string]*StoredHumanCheckPolicy, len(s.Entries)),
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

func (s *PersistentHumanCheckState) challengeKeys() [][]byte {
	if len(s.PrevChallengeKey) > 0 {
		return [][]byte{s.ChallengeKey, s.PrevChallengeKey}
	}
	return [][]byte{s.ChallengeKey}
}

func (s *PersistentHumanCheckState) clearanceKeys() [][]byte {
	if len(s.PrevClearanceKey) > 0 {
		return [][]byte{s.ClearanceKey, s.PrevClearanceKey}
	}
	return [][]byte{s.ClearanceKey}
}
