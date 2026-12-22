package monitoring

import (
	"github.com/deutschland-schild/schild/contract/config"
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

// RingsFor returns the rings New opens for monitoring.keep (defaults when
// keep is unset): the input of MetricsBoundBytes for the disk budget.
func RingsFor(k config.MonitoringKeep) []cm.Ring {
	if k.TenSecondsHours == 0 {
		k = config.MonitoringKeep{TenSecondsHours: config.DefaultKeepTenSecondsHours, MinuteHours: config.DefaultKeepMinuteHours, TenMinuteDays: config.DefaultKeepTenMinuteDays}
	}
	return cm.Rings(k.TenSecondsHours, k.MinuteHours, k.TenMinuteDays)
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
	return MetricsBoundBytesFor(rings, w, config.MonitoringWebsites{})
}

// MetricsBoundBytesFor is the documented bound of metrics.db for the given
// rings, w tracked websites, and monitoring.websites settings.
func MetricsBoundBytesFor(rings []cm.Ring, w int64, ws config.MonitoringWebsites) int64 {
	maxTracked := int64(ws.MaxTracked)
	if maxTracked <= 0 {
		maxTracked = websites.MaxTracked
	}
	w = min(max(w, 0), maxTracked+1) // tracked websites plus _other

	topRow10m := int64(rowSite10m)
	switch ws.TopLists {
	case config.SiteTopListsOff:
		topRow10m = rowSite10mNoTop
	case config.SiteTopListsSmall:
		topRow10m = rowSite10mSmall
	}
	topW := w
	if ws.TopLists == config.SiteTopListsOff {
		topW = 0
	} else if ws.TopListsActiveCap > 0 && int64(ws.TopListsActiveCap) < topW {
		topW = int64(ws.TopListsActiveCap)
	}
	baseW := w - topW

	var gw, site int64
	for _, r := range rings {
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
	if ws.MaxSizeMB > 0 {
		if capBytes := int64(ws.MaxSizeMB) << 20; capBytes < bound {
			return capBytes
		}
	}
	return bound
}
