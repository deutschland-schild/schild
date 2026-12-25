package behaviour_engine

// Wave lifecycle of the distributed detectors: the per-detector observers and
// trigger helpers, starting, extending, storing, emitting and sweeping waves,
// plus the operator-facing views on them. State, configuration and enforcement
// live in distributed.go.

import (
	"sort"
	"time"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/decisions"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/gateway/internal/feature/behaviour"
	event_log "github.com/deutschland-schild/schild/gateway/internal/feature/events"
	"github.com/deutschland-schild/schild/gateway/internal/lib/redact"
)

// waveTrigger is the route_tighten trigger of a failed request, or nil
// when the route has not reached its threshold. Senders are required so one
// client cannot trigger route_tighten and throttle the whole login route
// globally.
func (s *routeState) waveTrigger(rt config.DetectorThresholds, route string) *trigger2 {
	thr := max(float64(rt.Count), rt.Factor*s.baseline)
	senders := s.senders.estimate()
	failShare := s.failures / (s.failures + s.successes)
	newShare := s.newSenders / max(senders, 1)
	if s.failures >= thr && int(senders+0.5) >= minRouteWaveSenders && (failShare >= 0.7 || newShare >= 0.7) {
		return &trigger2{count: int(s.failures), threshold: int(thr + 0.5), window: rt.WindowS, senders: int(senders + 0.5), baseline: s.baseline, route: route}
	}
	return nil
}

// inconsistencyTrigger is the inconsistency trigger of one request on
// the route state: failed requests that are stage-0 inconsistent, in their
// own window, over at least minRouteWaveSenders senders.
func (s *routeState) inconsistencyTrigger(it config.DetectorThresholds, inconsistent, failed bool, now int64, route string) *trigger2 {
	isize := int64(it.WindowS) * int64(time.Second)
	if s.incStart == 0 || now-s.incStart >= isize {
		s.incStart, s.incFails, s.incAll = now, 0, 0
	}
	if !failed {
		return nil
	}
	s.incAll++
	if inconsistent {
		s.incFails++
	}
	senders := int(s.senders.estimate() + 0.5)
	if s.incFails >= it.Count && s.incFails*2 >= s.incAll && senders >= minRouteWaveSenders {
		return &trigger2{count: s.incFails, threshold: it.Count, window: it.WindowS, senders: senders, route: route}
	}
	return nil
}

// observeShape counts one request of a shape (FEAT-06 shape_wave) in its
// senders sketch and fires the wave when enough senders share the shape.
func (e *Engine) observeShape(c *compiled, r *Request, o Outcome, sender uint64, now int64, sh *sharer) {
	if o.Shape == "" || len(o.ShapeRules) == 0 || c.dist.mode[config.DetectorShapeWave] == config.DistributedOff {
		return
	}
	t := c.dist.thr[config.DetectorShapeWave]
	var n int
	e.d.shapes.with(o.Shape, true, func(s *shapeState) {
		if s.senders == nil {
			s.senders = newHLL(6)
		}
		if s.start == 0 || now-s.start >= int64(t.WindowS)*int64(time.Second) {
			s.start = now
			s.senders.reset()
		}
		s.lastSeen = now
		s.senders.add(sender)
		n = int(s.senders.estimate() + 0.5)
	})
	if sh != nil {
		sh.distShape(o.Shape, sender)
	}
	if n >= t.Count {
		e.fireWave(c, r, config.DetectorShapeWave, "", o.Shape, trigger2{count: n, threshold: t.Count, window: t.WindowS, senders: n, sig: o.Shape, rules: o.ShapeRules,
			route: redact.Path(r.Path)})
	}
}

// observeRoute counts one request of a route in route_wave and
// inconsistency (they share the route state), notes it for the other nodes of
// a group and fires the waves that reached their threshold.
func (e *Engine) observeRoute(c *compiled, r *Request, o Outcome, route, rk string, sender uint64, failed, first bool, now int64, sh *sharer) {
	h := host(r.Host)
	rt := c.dist.thr[config.DetectorRouteWave]
	it := c.dist.thr[config.DetectorInconsistency]
	var rw, inc *trigger2
	e.d.routes.with(rk, true, func(s *routeState) {
		s.roll(now, rt)
		s.lastSeen = now
		s.senders.add(sender)
		if first {
			s.newSenders++
		}
		if !failed {
			s.successes++
		} else {
			s.failures++
			rw = s.waveTrigger(rt, route)
		}
		inc = s.inconsistencyTrigger(it, r.Inconsistent, failed, now, route)
	})
	if sh != nil {
		sh.distRoute(h, route, func(rc *RouteCount) {
			sh.sender(&rc.Senders, sender)
			if first {
				rc.New++
			}
			if !failed {
				rc.Passed++
				return
			}
			rc.Failed++
			rc.IncAll++
			if r.Inconsistent {
				rc.IncFailed++
			}
		})
	}
	if rw != nil && c.dist.mode[config.DetectorRouteWave] != config.DistributedOff {
		e.fireWave(c, r, config.DetectorRouteWave, h, route, *rw)
	}
	if inc != nil && c.dist.mode[config.DetectorInconsistency] != config.DistributedOff {
		e.fireWave(c, r, config.DetectorInconsistency, h, route, *inc)
	}
}

// observeFingerprint counts fingerprint_cluster: one client stack, many
// senders, rotating agents.
func (e *Engine) observeFingerprint(c *compiled, r *Request, route, rk string, sender uint64, now int64, sh *sharer) {
	if r.Fingerprint == "" || c.dist.mode[config.DetectorFingerprintCluster] == config.DistributedOff {
		return
	}
	h := host(r.Host)
	ft := c.dist.thr[config.DetectorFingerprintCluster]
	var tg *trigger2
	e.d.fps.with(r.Fingerprint+"|"+rk, true, func(s *fpState) {
		if s.senders == nil {
			s.senders = newHLL(6)
		}
		if s.start == 0 || now-s.start >= int64(ft.WindowS)*int64(time.Second) {
			s.start = now
			s.senders.reset()
			s.uas = s.uas[:0]
		}
		s.lastSeen = now
		s.senders.add(sender)
		ua := uint32(hashString(r.UserAgent))
		found := false
		for _, x := range s.uas {
			if x == ua {
				found = true
				break
			}
		}
		if !found && len(s.uas) < 16 {
			s.uas = append(s.uas, ua)
		}
		if sh != nil {
			sh.distFP(r.Fingerprint, h, route, sender, ua)
		}
		n := int(s.senders.estimate() + 0.5)
		if n >= ft.Count && len(s.uas) >= 3 {
			tg = &trigger2{count: n, threshold: ft.Count, window: ft.WindowS, senders: n, fp: r.Fingerprint, fpKind: r.FPKind, strong: r.StrongFP, uas: len(s.uas), route: route}
		}
	})
	if tg != nil {
		e.fireWave(c, r, config.DetectorFingerprintCluster, h, route, *tg)
	}
}

// observeAccount counts account_wave: one account, many senders, and the
// wait that grows with every further failed attempt while it is attacked.
func (e *Engine) observeAccount(c *compiled, r *Request, o Outcome, route string, sender uint64, now int64, sh *sharer) {
	if !o.HasUser || c.dist.mode[config.DetectorAccountWave] == config.DistributedOff {
		return
	}
	h := host(r.Host)
	at := c.dist.thr[config.DetectorAccountWave]
	size := int64(at.WindowS) * int64(time.Second)
	var tg *trigger2
	e.d.accounts.with(o.UserHash, true, func(a *accountState) {
		if a.start == 0 || now-a.start >= size {
			a.start, a.failures, a.nSenders = now, 0, 0
		}
		a.lastSeen = now
		a.failures++
		a.addSender(sender)
		if sh != nil {
			defer func() { sh.distAccount(o.UserHash, sender, a.flagged > now) }()
		}
		if a.flagged > now {
			// every failed attempt while attacked doubles the wait
			a.attempts++
			a.next = now + int64(c.dist.accountWait(a.attempts))
			a.flagged = now + size
			return
		}
		if a.failures >= at.Count && a.nSenders >= 3 {
			a.flagged, a.attempts = now+size, 1
			a.next = now + int64(min(time.Duration(c.dist.slowdown.StartS)*time.Second, accountWaitCap))
			tg = &trigger2{count: a.failures, threshold: at.Count, window: at.WindowS, senders: a.nSenders, route: route}
		}
	})
	if tg != nil {
		e.fireWave(c, r, config.DetectorAccountWave, h, route, *tg)
	}
}

// fireWave starts a wave or extends a running one (never beyond
// max_minutes after its start).
func (e *Engine) fireWave(c *compiled, r *Request, detector, h, key string, t trigger2) {
	d := e.d
	now := r.Time
	mins := time.Duration(c.dist.tighten.Minutes) * time.Minute
	maxDur := time.Duration(c.dist.tighten.MaxMinutes) * time.Minute
	d.mu.Lock()
	k := waveKey(detector, h, key)
	if w := d.byKey[k]; w != nil && w.Ended.IsZero() && now.Before(w.Until.Add(cooldown)) {
		if t.fp != "" {
			if len(w.clusterFPs) < 16 {
				w.clusterFPs[t.fp] = true
			}
			w.strongCluster = w.strongCluster || t.strong
		}
		before := w.Until
		if w.Action == config.DistributedRespond {
			w.Until = minTime(now.Add(mins), w.Started.Add(maxDur)).Truncate(time.Second)
		}
		w.Senders, w.Count = max(w.Senders, t.senders), max(w.Count, t.count)
		if !w.Until.Equal(before) {
			e.noteWave(w, key) // the other nodes of a group extend it too
		}
		d.mu.Unlock()
		return
	}
	action := e.distAction(c, now)
	if c.dist.mode[detector] != config.DistributedRespond {
		action = config.DistributedObserve
	}
	id := msg.NewID()
	if e.share.Load() != nil {
		// In a group every node that detects this wave names it the same, so
		// it is one wave and one event (shared_dist.go).
		id = groupWaveID(detector, h, key, now)
		// A wave of this target that started in the same five minutes and
		// was ended since (by the operator) keeps its id; this is the next.
		for n := 1; d.waves[id] != nil && n < 8; n++ {
			id = derivedID("schild-wave-again", id)
		}
	}
	w := &wave{Wave: behaviour.Wave{ID: id, Detector: detector, Host: h, Route: t.route, Response: detectorResponse[detector], Mode: c.dist.mode[detector], Action: action,
		Started: now, Senders: t.senders, Count: t.count, Threshold: max(t.threshold, 1), WindowS: max(t.window, 1), Baseline: round2(t.baseline),
		Fingerprint: t.fp, FPKind: t.fpKind, UserAgents: t.uas, RequestSig: t.sig, WAFRules: t.rules}, clusterFPs: map[string]bool{}, strongCluster: t.strong}
	if action == config.DistributedObserve {
		w.Reason = e.distReason(c, now)
		w.Until = now.Add(mins).Truncate(time.Second) // cooldown reference only
	} else {
		w.Until = now.Add(mins).Truncate(time.Second)
	}
	if t.fp != "" {
		w.clusterFPs[t.fp] = true
	}
	if detector == config.DetectorShapeWave && action == config.DistributedRespond {
		w.Incident = decisions.NewIncident()
		if e.share.Load() != nil {
			w.Incident = groupIncident(w.ID) // one number on every node
		}
	}
	e.storeWave(w, k, now)
	e.noteWave(w, key)
	d.mu.Unlock()
	e.stats.add("wave:"+detector, now, 1)
	if !w.Incident.IsZero() && e.Sink.Incident != nil {
		e.Sink.Incident(Incident{Incident: w.Incident, EventID: w.ID, Time: now.UTC(), Host: w.Host,
			Reason: "distributed shape_block " + t.sig, Source: ShapeSource})
	}
	e.emitWave(w, r.Time)
}

// storeWave puts a wave into the tables, within capacityWaves. Called with
// dist.mu held.
func (e *Engine) storeWave(w *wave, k string, now time.Time) {
	d := e.d
	if len(d.waves) >= capacityWaves {
		oldest := ""
		for id, x := range d.waves {
			if !x.Active(now) && (oldest == "" || x.Started.Before(d.waves[oldest].Started)) {
				oldest = id
			}
		}
		if oldest == "" {
			for id := range d.waves {
				oldest = id
				break
			}
		}
		e.dropWave(oldest)
	}
	d.waves[w.ID] = w
	d.byKey[k] = w
}

// roll closes the window of a route when its time is over, and learns the
// baseline outside waves.
func (s *routeState) roll(now int64, rt config.DetectorThresholds) {
	if s.senders == nil {
		s.senders = newHLL(8)
	}
	if s.start == 0 {
		s.start = now
	}
	if now-s.start < int64(rt.WindowS)*int64(time.Second) {
		return
	}
	if s.failures < max(float64(rt.Count), rt.Factor*s.baseline) {
		if s.windows == 0 {
			s.baseline = s.failures
		} else {
			s.baseline = 0.9*s.baseline + 0.1*s.failures
		}
		s.windows++
	}
	s.start, s.failures, s.successes, s.newSenders = now, 0, 0, 0
	s.senders.reset()
}

func (e *Engine) dropWave(id string) {
	w := e.d.waves[id]
	delete(e.d.waves, id)
	if w == nil {
		return
	}
	for k, x := range e.d.byKey {
		if x == w {
			delete(e.d.byKey, k)
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (e *Engine) emitWave(w *wave, t time.Time) {
	if e.Sink.Emit == nil {
		return
	}
	mode := config.DistributedObserve
	if w.Mode == config.DistributedRespond {
		mode = config.DistributedRespond
	}
	d := events.DistributedDetectedData{WaveID: w.ID, Detector: w.Detector, Host: trim(w.Host, 253), Route: trim(w.Route, 512), Senders: w.Senders, Count: w.Count,
		Threshold: w.Threshold, WindowS: w.WindowS, Baseline: w.Baseline, Fingerprint: w.Fingerprint, FingerprintKind: w.FPKind, UserAgents: w.UserAgents,
		RequestSig: w.RequestSig, WAFRules: capInts(w.WAFRules, 32), Response: w.Response, Mode: mode, Action: w.Action, Reason: w.Reason}
	if w.Action == config.DistributedRespond {
		d.Until = w.Until.UTC().Format("2006-01-02T15:04:05Z")
	}
	e.Sink.Emit(w.ID, events.DistributedDetected, t, d, event_log.Index{Host: d.Host, Path: d.Route, Outcome: w.Action, Incident: w.Incident,
		Summary: "distributed " + w.Detector + " " + w.Action})
}

func capInts(x []int, n int) []int {
	x = append([]int(nil), x...)
	sort.Ints(x)
	if len(x) > n {
		x = x[:n]
	}
	return x
}

// endWave records the end of a response.
func (e *Engine) endWave(w *wave, at time.Time, reason string) {
	w.Ended, w.EndReason = at, reason
	// A wave another node detected ends at its time on every node; the node
	// that detected it writes the event.
	if e.Sink.Emit == nil || (w.foreign && reason == "expired") {
		return
	}
	dur := int(at.Sub(w.Started) / time.Second)
	d := events.DistributedEndedData{WaveID: w.ID, Detector: w.Detector, Host: trim(w.Host, 253), Route: trim(w.Route, 512), Reason: reason,
		DurationS: min(max(dur, 0), 7200), Stopped: w.Stopped}
	id := ""
	if e.share.Load() != nil {
		id = derivedID("schild-wave-ended", w.ID) // one end per wave in a group
	}
	e.Sink.Emit(id, events.DistributedEnded, at, d, event_log.Index{Host: d.Host, Path: d.Route, Summary: "distributed " + w.Detector + " ended " + reason})
}

// EndWave ends a running response early (operator). ok is false when the
// wave is unknown; active false when it was not running.
func (e *Engine) EndWave(id string) (w behaviour.Wave, ok, active bool) {
	now := e.now()
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	x := e.d.waves[id]
	if x == nil {
		return behaviour.Wave{}, false, false
	}
	if !x.Active(now) {
		return x.copy(), true, false
	}
	e.endWave(x, now, "operator")
	for k, y := range e.d.byKey {
		if y == x {
			_, _, key := cutWaveKey(k)
			e.noteWave(x, key) // it ends on every node of a group
		}
	}
	return x.copy(), true, true
}

func (w *wave) copy() behaviour.Wave {
	c := w.Wave
	c.WAFRules = append([]int(nil), w.WAFRules...)
	return c
}

// WaveByID returns the in-memory state of a wave (lost on restart).
func (e *Engine) WaveByID(id string) (behaviour.Wave, bool) {
	e.d.mu.Lock()
	defer e.d.mu.Unlock()
	w := e.d.waves[id]
	if w == nil {
		return behaviour.Wave{}, false
	}
	return w.copy(), true
}

// Waves24h counts waves per detector in the last 24 h.
func (e *Engine) Waves24h(detector string) int { return int(e.stats.sum("wave:"+detector, e.now())) }

// LearnUntil is the end of the learning period (zero when unknown).
func (e *Engine) LearnUntil() time.Time {
	t := e.cfg.Load().dist.learnUntil
	if t.Year() == 9999 {
		return time.Time{}
	}
	return t
}

// DistributedMode returns the configured and the effective mode.
func (e *Engine) DistributedMode(id string) (mode, effective string) {
	c := e.cfg.Load()
	mode = c.dist.mode[id]
	effective = mode
	if mode == config.DistributedRespond && e.distAction(c, e.now()) != config.DistributedRespond {
		effective = config.DistributedObserve
	}
	return mode, effective
}

// DistributedThresholds returns the effective thresholds of a detector.
func (e *Engine) DistributedThresholds(id string) config.DetectorThresholds {
	return e.cfg.Load().dist.thr[id]
}

// sweepDistributed ends expired responses and drops idle state.
func (e *Engine) sweepDistributed(now time.Time) {
	n := now.UnixNano()
	d := e.d
	d.mu.Lock()
	for id, w := range d.waves {
		if w.Action == config.DistributedRespond && w.Ended.IsZero() && !now.Before(w.Until) {
			e.endWave(w, w.Until, "expired")
		}
		if now.Sub(w.Started) > 24*time.Hour {
			e.dropWave(id)
		}
	}
	d.mu.Unlock()
	d.routes.sweep(func(_ string, s *routeState) bool { return n-s.lastSeen > int64(7*24*time.Hour) })
	d.accounts.sweep(func(_ uint64, a *accountState) bool { return n-a.lastSeen > int64(time.Hour) && a.flagged < n })
	d.fps.sweep(func(_ string, s *fpState) bool { return n-s.lastSeen > int64(time.Hour) })
	d.shapes.sweep(func(_ string, s *shapeState) bool { return n-s.lastSeen > int64(time.Hour) })
}

// JA4Header is the configured header of a trusted TLS terminator ("" = none).
func (e *Engine) JA4Header() string { return e.cfg.Load().dist.ja4Header }

// DistSizes reports table sizes (tests).
func (e *Engine) DistSizes() (routes, accounts, fps, shapes, waves int) {
	e.d.mu.Lock()
	waves = len(e.d.waves)
	e.d.mu.Unlock()
	return e.d.routes.len(), e.d.accounts.len(), e.d.fps.len(), e.d.shapes.len(), waves
}
