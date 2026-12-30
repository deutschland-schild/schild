package monitoring

import (
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
)

// Coverage says whether TotalsCovered counted the whole range (FEAT-04 open items
// 2026-10-29, WebsiteDetail.traffic_24h_partial and _since).
type Coverage struct {
	// Partial: the counters miss a part of the range - a schild start, a
	// gap or a bucket marked partial inside it, or the range begins before
	// the first counted bucket.
	Partial bool
	// Since is the start of the counted window when it begins later than
	// the range: the first bucket after a schild start or the oldest
	// bucket the ring still holds (zero = the whole range).
	Since time.Time
}

// Gap is a stretch of the 10 min ring without buckets between two that
// exist (schild was down or did not write).
type Gap struct{ From, To time.Time }

// SiteNumbers is the TrafficNow of one website (the last 60 s in 10 s steps),
// its website hints and its counters of the last 5 minutes (status rules).
// HasData false: the website is not tracked or has had no traffic since start.
type SiteNumbers struct {
	Now     *TrafficNow
	Window  websites.Traffic
	Hints   []cm.HealthHint
	HasData bool
}

// TrafficNow is the traffic part of MonitoringNow (last 60 s and 10 s);
// the same type as WebsiteSummary.now (v0.5, FEAT-04).
type TrafficNow = cm.TrafficNow

// SiteNow is one site card of MonitoringNow (FEAT-04).
type SiteNow struct {
	Site         string   `json:"site"`
	Label        string   `json:"label,omitempty"`
	RequestsPerS float64  `json:"requests_per_s"`
	StoppedShare *float64 `json:"stopped_share"`
}

// MonitoringNow is the answer of getMonitoringNow.
type MonitoringNow struct {
	GeneratedAt string          `json:"generated_at"`
	StartedAt   string          `json:"started_at"`
	Site        string          `json:"site,omitempty"`
	Traffic     TrafficNow      `json:"traffic"`
	Server      *cm.ServerNow   `json:"server"`
	Hints       []cm.HealthHint `json:"hints"`
	// Cluster: in a group of gateways, the nodes the answer covers.
	Cluster *cm.ClusterScope `json:"cluster,omitempty"`
	Sites   []SiteNow        `json:"sites,omitempty"`
}

// BreakdownCounts are the totals of a breakdown.
type BreakdownCounts struct {
	Requests   int64 `json:"requests"`
	Stopped    int64 `json:"stopped"`
	WouldBlock int64 `json:"would_block"`
}

// TrafficBreakdown is the answer of getTrafficBreakdown. Exact says how
// the numbers are made (counted vs bounded top list); Partial says the
// window was not fully covered (a partial bucket, a gap or a schild start
// inside it). Source is "rings" (the request ring is not wired yet).
type TrafficBreakdown struct {
	By              string          `json:"by"`
	From            string          `json:"from"`
	To              string          `json:"to"`
	Resolution      string          `json:"resolution"`
	Site            string          `json:"site,omitempty"`
	Exact           bool            `json:"exact"`
	Partial         bool            `json:"partial,omitempty"`
	GapKind         string          `json:"gap_kind,omitempty"`
	Source          string          `json:"source,omitempty"`
	BotVerification *bool           `json:"bot_verification,omitempty"`
	Total           BreakdownCounts `json:"total"`
	Items           []cm.TopEntry   `json:"items"`
	Other           BreakdownCounts `json:"other"`
	// Cluster: in a group of gateways, the nodes the answer adds up.
	Cluster *cm.ClusterScope `json:"cluster,omitempty"`
}
