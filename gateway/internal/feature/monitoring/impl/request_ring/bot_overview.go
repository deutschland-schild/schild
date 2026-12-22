package request_ring

import (
	"context"
	"math"
	"sort"
	"time"

	cm "github.com/deutschland-schild/schild/contract/monitoring"
	cr "github.com/deutschland-schild/schild/contract/requests"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring/reqring"
)

// BotOverview answers getBotOverview: requests and bytes per bot category
// and per catalogue bot, last seen, verification counts and the robots.txt
// behaviour (observation only). dir may be nil (no catalogue loaded).
func (r *RequestRing) BotOverview(ctx context.Context, dir reqring.BotDirectory, site string, from, to time.Time) (cr.BotOverview, error) {
	sc, err := r.scanBots(ctx, site, from, to)
	if err != nil {
		return cr.BotOverview{}, err
	}
	out := cr.BotOverview{From: reqring.FormatMs(from.UnixMilli()), To: reqring.FormatMs(to.UnixMilli()), Site: site, Ranges: []cr.RangeInfo{},
		Categories: []cr.CategoryEntry{}, Bots: []cr.BotEntry{}, SampleRate: sc.MinRate}
	if out.SampleRate <= 0 {
		out.SampleRate = 1
	}
	if dir != nil {
		out.CatalogueVersion = dir.CatalogueVersion()
		out.Verification = dir.Settings()
		if rs := dir.Ranges(); rs != nil {
			out.Ranges = rs
		}
	}
	if out.CatalogueVersion == "" {
		out.CatalogueVersion = "2000-01-01.0" // no catalogue loaded
	}
	for c, v := range sc.Categories {
		out.Categories = append(out.Categories, cr.CategoryEntry{Category: pick(cm.BotCategories, c), Requests: roundToInt(v[0]), BytesOut: roundToInt(v[1]), Bots: int(v[2])})
	}
	sort.Slice(out.Categories, func(i, j int) bool {
		if out.Categories[i].Requests != out.Categories[j].Requests {
			return out.Categories[i].Requests > out.Categories[j].Requests
		}
		return out.Categories[i].Category < out.Categories[j].Category
	})
	robotsKnown := dir != nil && (site == "" || dir.RobotsFetched(site))
	for id, b := range sc.Bots {
		e := cr.BotEntry{ID: botName(dir, id), Name: botName(dir, id), Category: pick(cm.BotCategories, b.Category), Requests: roundToInt(b.Requests),
			BytesOut: roundToInt(b.BytesOut), LastSeen: reqring.FormatMs(b.LastSeen),
			Verification: cr.BotCounts{Verified: roundToInt(b.Verif[reqring.VerificationVerified]), Claimed: roundToInt(b.Verif[reqring.VerificationClaimed] + b.Verif[reqring.VerificationNone]),
				Mismatch: roundToInt(b.Verif[reqring.VerificationMismatch]), UnknownStale: roundToInt(b.Verif[reqring.VerificationUnknownStale])},
			Blocked: roundToInt(b.Blocked), WouldBlock: roundToInt(b.WouldBlock)}
		e.Operator = "unbekannt"
		if dir != nil {
			if cb := dir.Bot(id); cb != nil {
				e.ID, e.Name, e.Operator, e.Category = cb.ID, cb.Name, cb.Operator, cb.Category
				if cb.RobotsToken != "" {
					rb := &cr.Robots{Token: cb.RobotsToken, DisallowedRequests: roundToInt(b.Disallowed), Respects: "unclear"}
					if b.RobotsRead > 0 {
						s := reqring.FormatMs(b.RobotsRead)
						rb.ReadAt = &s
					}
					switch {
					case rb.DisallowedRequests > 0:
						rb.Respects = "no"
					case robotsKnown && rb.ReadAt != nil:
						rb.Respects = "yes"
					}
					e.Robots = rb
				}
			}
		}
		out.Bots = append(out.Bots, e)
	}
	sort.Slice(out.Bots, func(i, j int) bool {
		if out.Bots[i].Requests != out.Bots[j].Requests {
			return out.Bots[i].Requests > out.Bots[j].Requests
		}
		return out.Bots[i].ID < out.Bots[j].ID
	})
	return out, nil
}

func roundToInt(v float64) int64 { return int64(math.Round(v)) }
