package modules

import (
	"context"
	"time"

	"github.com/deutschland-schild/schild/contract/access"
	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
)

// What the integration API needs from other features.
//
// TEMPORARY (RFC-0153, phase 4): internal/app does this for features that are
// no modules yet. When one becomes a module, it brings its part to the
// integration API itself, and its types leave this file.

// ForIntegrationAPI is that part of Core.
type ForIntegrationAPI struct {
	// Monitor is traffic monitoring, nil when it is off.
	Monitor *monitoring.Monitor
	// Website returns the detail of a website as the dashboard shows it.
	Website    func(ctx context.Context, id string, now time.Time) (websites.Detail, bool)
	Exceptions *ExceptionDeps
	Allowlist  *AllowlistDeps
	Blocks     *BlockDeps
	Access     *AccessDeps
}

// ExceptionDeps are the rule exceptions, implemented by the app. Every call
// names the website of the session; the app answers and changes nothing of
// another website.
type ExceptionDeps struct {
	// List returns the exceptions of one website.
	List func(ctx context.Context, website string) []contractapi.RuleException
	// Create sets an exception as the portal key. It refuses with
	// integration.CodeExceptionCap when the website holds
	// integration.MaxExceptionsPerWebsite set through the integration API.
	Create func(ctx context.Context, req contractapi.ExceptionRequest, keyID, label string) (contractapi.RuleException, error)
	// Remove takes out of an exception of the website the rules that were
	// set through the integration API. found is false for an unknown key and for a key
	// of another website; own is false for an exception that holds no such
	// rule.
	Remove func(ctx context.Context, website, key string, reason, keyID, label string) (found, own bool, err error)
}

// ErrExceptionRefused wraps the reason of a refused exception; the code is the
// problem code of the answer.
type ErrExceptionRefused struct {
	Code   string
	Status int
	Detail string
}

func (e *ErrExceptionRefused) Error() string { return e.Code + ": " + e.Detail }

// AllowlistEntryRecord is the app-level record for website-scoped own IPs.
type AllowlistEntryRecord struct {
	ID        string
	IP        string
	CIDR      string
	Host      string
	Label     string
	Level     string
	Expires   string
	SetBy     string
	CreatedAt time.Time
}

// AllowlistDeps are website-scoped own IPs, implemented by the app.
type AllowlistDeps struct {
	List   func(ctx context.Context, website string) []AllowlistEntryRecord
	Create func(ctx context.Context, website, ip, cidr, host, label, expires, keyID, keyLabel, actor string) (AllowlistEntryRecord, error)
	Remove func(ctx context.Context, website, id string) (found, own bool, err error)
	// IsCap reports whether err is the per-website allowlist cap.
	IsCap func(err error) bool
}

// WebsiteBlock is one website-scoped manual block (FEAT-10 / portal blocks).
type WebsiteBlock struct {
	ID         string    `json:"id"`
	Website    string    `json:"website"`
	IP         string    `json:"ip,omitempty"`
	CIDR       string    `json:"cidr,omitempty"`
	Reason     string    `json:"reason"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	SetBy      string    `json:"set_by"` // integration | dashboard
	TokenID    string    `json:"token_id,omitempty"`
	TokenLabel string    `json:"token_label,omitempty"`
	Actor      string    `json:"actor,omitempty"`
}

// BlockDeps are website-scoped manual blocks and automatic block releases.
type BlockDeps struct {
	List    func(ctx context.Context, website string) []WebsiteBlock
	Create  func(ctx context.Context, website, ip, cidr, reason string, dur time.Duration, keyID, keyLabel, actor string) (WebsiteBlock, error)
	Remove  func(ctx context.Context, website, id string) (found, own bool, err error)
	Release func(ctx context.Context, website, incident, reason string) (found, released bool, err error)
	IsCap   func(err error) bool
}

// AccessEntry is the access protection of one website.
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

// AccessDeps are per-website access protection and maintenance mode,
// implemented by the app.
type AccessDeps struct {
	Get            func(website string) (*AccessEntry, *AccessMaintenance)
	SetAccess      func(ctx context.Context, website string, p access.Protection, password *string, removePassword bool, user string) (*AccessEntry, error)
	RemoveAccess   func(ctx context.Context, website, user string) (bool, error)
	SetMaintenance func(ctx context.Context, website string, on bool, message, user string) (*AccessMaintenance, error)
}
