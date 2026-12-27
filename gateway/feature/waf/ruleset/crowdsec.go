package ruleset

import (
	"errors"

	"github.com/deutschland-schild/schild/contract/crowdsec"
)

// ErrNoSnapshot: Reset has no image snapshot to go back to.
var ErrNoSnapshot = errors.New("hub: no image snapshot")

// Refusal is the last refused update.
type Refusal struct {
	At   string `json:"at"`
	Code string `json:"code"`
}

// Change counts the last change of the running set.
type Change struct {
	Added   int `json:"added"`
	Changed int `json:"changed"`
	Removed int `json:"removed"`
}

// CrowdsecRule is the crowdsec object of a rule in both APIs.
type CrowdsecRule struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Licence       string   `json:"licence"`
	Label         string   `json:"label,omitempty"`
	Description   string   `json:"description,omitempty"`
	CVEs          []string `json:"cves,omitempty"`
	CWEs          []string `json:"cwes,omitempty"`
	Attack        []string `json:"attack,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	FirstSeen     string   `json:"first_seen,omitempty"`
	ChangedAt     string   `json:"changed_at,omitempty"`
	SettlingUntil *string  `json:"settling_until,omitempty"`
}

// CrowdsecInfo is the crowdsec object of a RuleRepository in both APIs.
type CrowdsecInfo struct {
	UpdateState         string                 `json:"update_state"`
	AutoUpdate          bool                   `json:"auto_update"`
	AutoUpdateIntervalS int                    `json:"auto_update_interval_s,omitempty"`
	Pin                 string                 `json:"pin,omitempty"`
	SettlingS           int                    `json:"settling_s"`
	SetSource           string                 `json:"set_source"`
	Skipped             []crowdsec.SkippedRule `json:"skipped"`
	IndexSHA256         string                 `json:"index_sha256,omitempty"`
	HubCommit           string                 `json:"hub_commit,omitempty"`
	LastCheckAt         *string                `json:"last_check_at,omitempty"`
	LastChange          *Change                `json:"last_change,omitempty"`
	LastRefusal         *Refusal               `json:"last_refusal,omitempty"`
	SnapshotAt          *string                `json:"snapshot_at,omitempty"`
	SnapshotAgeDays     *int                   `json:"snapshot_age_days,omitempty"`
}

// IndexInfo names the index a node runs from a download.
type IndexInfo struct {
	// Digest is the SHA-256 of the index, in hex.
	Digest string `json:"digest"`
	ETag   string `json:"etag,omitempty"`
	// Pin is crowdsec.pin in the settings of the node that downloaded it; only nodes
	// with the same pin take it.
	Pin string `json:"pin,omitempty"`
	// FetchedAt is when the index was downloaded from the hub (RFC 3339).
	FetchedAt string `json:"fetched_at"`
}
