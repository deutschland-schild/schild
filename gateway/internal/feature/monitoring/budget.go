package monitoring

import (
	cm "github.com/deutschland-schild/schild/contract/monitoring"
	"github.com/deutschland-schild/schild/contract/websites"
)

// StorageBudget is the storage_budget hint as the app decided it.
type StorageBudget struct {
	// Active: available - max(0, budget - used) < reserve.
	Active bool
	// Path is storage.path (the hint's object).
	Path string
	// Value: the bytes that would stay available once the bounds filled
	// (available - need); Threshold: the reserve.
	Value, Threshold float64
}

// StorageBounds is what the monitoring may store, by its settings alone. The disk budget
// (ADR-0011) counts it, also before a gateway runs. The zero value stores nothing.
type StorageBounds struct {
	// Rings are those of metrics.db, none while the monitoring is off.
	Rings []cm.Ring
	// MaxTrackedWebsites have numbers of their own. It holds while the monitoring is off
	// too: the list of websites says of each whether it does. 0: websites.MaxTracked.
	MaxTrackedWebsites int
	// WebsiteTopK is how many entries the top lists of a website have, 0 for no lists.
	WebsiteTopK int
	// TopListsActiveCap: only that many websites have top lists, 0 for all.
	TopListsActiveCap int
	// MetricsMaxSizeMB caps metrics.db, 0 for no cap.
	MetricsMaxSizeMB int
	// RequestsMaxSizeMB caps the request ring, 0 while it is off.
	RequestsMaxSizeMB int
}

// HasStorageBounds is the module while it runs, and its factory before.
type HasStorageBounds interface {
	StorageBounds() StorageBounds
}

// PlansStorage is the factory of the module. Before a gateway runs, somebody else fills it
// with the settings of the config, sets the defaults and checks them.
type PlansStorage interface {
	HasStorageBounds
	SetDefaults()
	Check() error
}

// Worst-case stored bucket sizes (bytes: the ring row plus its part rows
// with 16 bytes and the owner per part for the row header) of the three
// rings for the gateway and per tracked website. Measured (FEAT-04 fix round
// 2) with the adversarial input of the FEAT-04 re-measurement (B 3.4,
// testlab/measure/monitoring/d36n): three 64-character path segments the path template
// keeps, 63-character referrer labels, random AS names, every list full,
// and a host with 17 mounts, 17 devices and 16 interfaces with long names
// (the sampler keeps at most 16 mounts and 16 interfaces); top list keys
// and labels cut at maxTopKeyBytes (64). Measured / bound:
//
//	gateway  10 s 5 215 / 6 KiB   1 min 17 558 / 20 KiB   10 min 19 469 / 22 KiB
//	website  10 s   160 / 192 B   1 min    310 / 384 B    10 min  4 225 / 5 KiB
//
// The per-website part of the 10 s and 1 min rows is counters, histograms
// and estimates; the 10 min part adds the website's top lists
// (cm.SiteTopK). TestMetricsSizeBound checks the plain-host worst case
// against these numbers.
const (
	rowGateway10s   = 6 << 10
	rowGateway1m    = 20 << 10
	rowGateway10m   = 22 << 10
	rowSite10s      = 192
	rowSite1m       = 384
	rowSite10m      = 5 << 10
	rowSite10mSmall = 1536
	rowSite10mNoTop = 512
	// gatewayOverhead and siteOverhead: SQLite pages, page fill and
	// indexes, in percent of the bucket bytes (see MetricsBoundBytes).
	gatewayOverhead = 140
	siteOverhead    = 115
)

// RowBound10s, RowBound1m and RowBound10m are the largest row of each ring
// with w tracked websites.
func RowBound10s(w int64) int64 { return rowGateway10s + w*rowSite10s }

func RowBound1m(w int64) int64 { return rowGateway1m + w*rowSite1m }

func RowBound10m(w int64) int64 { return rowGateway10m + w*rowSite10m }

// MetricsBoundBytes is the documented bound of metrics.db for the given
// rings and w tracked websites (at most websites.MaxTracked, plus _other):
//
//	gateway  = slots10s*6 KiB + slots1m*20 KiB + slots10m*22 KiB
//	websites = w * (slots10s*192 B + slots1m*384 B + slots10m*5 KiB)
//	bound    = gateway*1.40 + websites*1.15
//
// The factors are SQLite's pages, page fill and indexes, measured with
// every slot holding the worst-case bucket: the gateway rows (small rows
// of the ring tables) 1.40, the website parts (a few KiB each, full
// overflow pages) 1.15. The file stops growing once every slot was
// written; traffic and key cardinality do not change it beyond this.
func MetricsBoundBytes(rings []cm.Ring, w int64) int64 {
	return StorageBounds{Rings: rings, WebsiteTopK: cm.SiteTopK}.MetricsBoundBytes(w)
}

// MetricsBoundBytes is the documented bound of metrics.db with w tracked websites and the
// settings of monitoring.websites, 0 while the monitoring is off.
func (b StorageBounds) MetricsBoundBytes(w int64) int64 {
	maxTracked := int64(b.MaxTrackedWebsites)
	if maxTracked <= 0 {
		maxTracked = websites.MaxTracked
	}
	w = min(max(w, 0), maxTracked+1) // tracked websites plus _other

	topRow10m := int64(rowSite10m)
	switch {
	case b.WebsiteTopK == 0:
		topRow10m = rowSite10mNoTop
	case b.WebsiteTopK < cm.SiteTopK:
		topRow10m = rowSite10mSmall
	}
	topW := w
	if b.WebsiteTopK == 0 {
		topW = 0
	} else if b.TopListsActiveCap > 0 && int64(b.TopListsActiveCap) < topW {
		topW = int64(b.TopListsActiveCap)
	}
	baseW := w - topW

	var gw, site int64
	for _, r := range b.Rings {
		n := int64(r.Slots())
		switch r.Resolution {
		case cm.Res10s:
			gw += n * rowGateway10s
			site += w * n * rowSite10s
		case cm.Res1m:
			gw += n * rowGateway1m
			site += w * n * rowSite1m
		default:
			gw += n * rowGateway10m
			site += topW*n*topRow10m + baseW*n*rowSite10mNoTop
		}
	}
	bound := gw*gatewayOverhead/100 + site*siteOverhead/100
	if b.MetricsMaxSizeMB > 0 {
		if capBytes := int64(b.MetricsMaxSizeMB) << 20; capBytes < bound {
			return capBytes
		}
	}
	return bound
}
