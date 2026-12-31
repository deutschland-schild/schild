// Package fleet implements the private Fleet Zone of schild-lab (RFC-0146, ADR-0013):
// managing attached headless gateways, gateway groups with simple modes,
// cross-gateway IP blocks over the existing gateway agent API, and own fleet
// rules. All state lives in its own <data>/fleet.db file, strictly isolated
// from the IP-free lab store (<data>/store.db) and queue.
package fleet

import "time"

const DefaultTenant = "default"

// Block propagation modes for a gateway group.
const (
	BlockPropOff     = "off"
	BlockPropSuggest = "suggest"
	BlockPropAuto    = "auto"
)

// Rule rollout modes for a gateway group.
const (
	RuleRolloutManual     = "manual"
	RuleRolloutAutoDetect = "auto_detect"
	RuleRolloutAutoBlock  = "auto_block"
)

// MaxAutoPropTTLSeconds caps automatically propagated group blocks at 24 h (ADR-0013).
const MaxAutoPropTTLSeconds = 86400

// Group is a logical group of gateways inside the operator's own network.
type Group struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	Name             string    `json:"name"`
	Description      string    `json:"description,omitempty"`
	BlockPropagation string    `json:"block_propagation"` // off | suggest | auto
	RuleRollout      string    `json:"rule_rollout"`      // manual | auto_detect | auto_block
	UpdatedAt        time.Time `json:"updated_at"`
}

// WebsiteSnapshot is a cached summary of one website on an attached gateway.
type WebsiteSnapshot struct {
	ID             string  `json:"id"`
	Label          string  `json:"label,omitempty"`
	GatewayID      string  `json:"gateway_id"`
	Gateway        string  `json:"gateway"`
	GroupID        string  `json:"group_id"`
	Mode           string  `json:"mode,omitempty"` // block | detect | off (legacy: protect | observe)
	Status         string  `json:"status"`         // ok | attention | disrupted | unknown
	Requests24     int64   `json:"requests_24h"`
	Stopped24      int64   `json:"stopped_24h"`
	RequestsPerSec float64 `json:"requests_per_s,omitempty"`
	BlockedPct     float64 `json:"blocked_pct,omitempty"`
	LatencyP95     float64 `json:"latency_p95_ms"`
	Reason         string  `json:"reason,omitempty"`
}

// GatewayMetrics holds live, in-memory monitoring metrics for one gateway
// (never persisted to fleet.db so bbolt sees zero monitoring write churn).
type GatewayMetrics struct {
	RequestsPerSec float64   `json:"requests_per_s"`
	BlockedPct     float64   `json:"blocked_pct"`
	LatencyP95MS   float64   `json:"latency_p95_ms"`
	ActiveBlocks   int       `json:"active_blocks"`
	StreamMode     string    `json:"stream_mode"` // sse | poll | off
	UpdatedAt      time.Time `json:"updated_at"`
}

// FleetEvent is one pseudonymised event received from an attached gateway via
// GET /agent/v0/events/stream (SSE) or GET /agent/v0/events (poll fallback).
// Held in an in-memory ring buffer inside Manager.
type FleetEvent struct {
	ID         string    `json:"id"`
	Time       time.Time `json:"time"`
	GatewayID  string    `json:"gateway_id"`
	Gateway    string    `json:"gateway"`
	GroupID    string    `json:"group_id"`
	Site       string    `json:"site,omitempty"`
	Type       string    `json:"type"`
	Outcome    string    `json:"outcome"`
	Score      int       `json:"score"`
	NetClass   string    `json:"net_class,omitempty"`
	RuleID     string    `json:"rule_id,omitempty"`
	Summary    string    `json:"summary,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	Source     string    `json:"source"` // sse | poll
}

// EventFilter scopes GET /api/v0/fleet/events queries.
type EventFilter struct {
	GroupID   string
	GatewayID string
	Site      string
	Outcome   string
	MinScore  int
	Query     string
	Limit     int
}

// Gateway is one attached headless Schild gateway reached over its agent API.
// Token is never serialized to JSON (M10); persistence uses storedGateway in store.go.
type Gateway struct {
	ID         string            `json:"id"`
	TenantID   string            `json:"tenant_id"`
	Name       string            `json:"name"`
	Endpoint   string            `json:"endpoint"` // e.g. http://127.0.0.1:18789
	Token      string            `json:"-"`
	HasToken   bool              `json:"has_token"`
	GroupID    string            `json:"group_id"`
	Status     string            `json:"status"` // ok | attention | unreachable
	Version    string            `json:"version,omitempty"`
	LastSyncAt *time.Time        `json:"last_sync_at,omitempty"`
	LastError  string            `json:"last_error,omitempty"`
	Metrics    *GatewayMetrics   `json:"metrics,omitempty"`
	Websites   []WebsiteSnapshot `json:"websites"`
	CreatedAt  time.Time         `json:"created_at"`
}

// Public returns a copy of g with its bearer token stripped and non-nil slices.
func (g Gateway) Public() Gateway {
	g.HasToken = g.Token != ""
	g.Token = ""
	if g.Websites == nil {
		g.Websites = make([]WebsiteSnapshot, 0)
	}
	return g
}

// TargetResult records the outcome of rolling out a fleet block on one gateway (H1).
type TargetResult struct {
	GatewayID string `json:"gateway_id"`
	Gateway   string `json:"gateway"`
	Status    string `json:"status"` // blocked | would_block | already_blocked | refused | unreachable
	Incident  string `json:"incident,omitempty"`
	Error     string `json:"error,omitempty"`
}

// FleetBlock is a timed IP block rolled out inside the operator's own fleet.
type FleetBlock struct {
	ID            string            `json:"id"`
	TenantID      string            `json:"tenant_id"`
	IP            string            `json:"ip"`
	NetClass      string            `json:"net_class,omitempty"`
	GroupID       string            `json:"group_id,omitempty"`
	OriginGateway string            `json:"origin_gateway,omitempty"`
	OriginKind    string            `json:"origin_kind"` // manual | group_auto | group_suggest
	CreatedBy     string            `json:"created_by,omitempty"`
	Reason        string            `json:"reason"`
	DurationS     int               `json:"duration_s"`
	CreatedAt     time.Time         `json:"created_at"`
	ExpiresAt     time.Time         `json:"expires_at"`
	Incidents     map[string]string `json:"incidents,omitempty"` // gateway_id -> incident number (only when Changed==true, H2)
	Targets       []string          `json:"targets"`
	Results       []TargetResult    `json:"results"`
}

// FleetRule is an operator-owned SecLang rule for the private fleet repository.
type FleetRule struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	GroupID   string    `json:"group_id"` // "all" or group id
	Action    string    `json:"action"`   // detect | block
	SecLang   string    `json:"seclang"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// InboxItem is an open fleet decision (e.g. suggested group block propagation).
type InboxItem struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	Kind          string    `json:"kind"` // block_suggest
	Title         string    `json:"title"`
	Detail        string    `json:"detail"`
	GroupID       string    `json:"group_id"`
	OriginGateway string    `json:"origin_gateway"`
	IP            string    `json:"ip"`
	NetClass      string    `json:"net_class,omitempty"`
	DurationS     int       `json:"duration_s"`
	Reason        string    `json:"reason"`
	SourceInc     string    `json:"source_incident,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Overview is the summary returned by GET /api/v0/fleet/overview.
type Overview struct {
	Gateways      []Gateway         `json:"gateways"`
	Groups        []Group           `json:"groups"`
	Websites      []WebsiteSnapshot `json:"websites"`
	Blocks        []FleetBlock      `json:"blocks"`
	Rules         []FleetRule       `json:"rules"`
	Inbox         []InboxItem       `json:"inbox"`
	RuleVersion   int               `json:"rule_version"`
	GatewaysOK    int               `json:"gateways_ok"`
	GatewaysTotal int               `json:"gateways_total"`
	EventCount    int               `json:"event_count"`
	LiveStreams   int               `json:"live_streams"`
}

// ValidBlockProp reports whether s is a valid block_propagation mode.
func ValidBlockProp(s string) bool {
	return s == BlockPropOff || s == BlockPropSuggest || s == BlockPropAuto
}

// ValidRuleRollout reports whether s is a valid rule_rollout mode.
func ValidRuleRollout(s string) bool {
	return s == RuleRolloutManual || s == RuleRolloutAutoDetect || s == RuleRolloutAutoBlock
}
