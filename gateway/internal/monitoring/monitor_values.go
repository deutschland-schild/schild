package monitoring

import cm "github.com/deutschland-schild/schild/contract/monitoring"

type gaugeAgg struct {
	sum, min, max float64
	n             int
}

func (g *gaugeAgg) add(v float64) {
	if g.n == 0 || v < g.min {
		g.min = v
	}
	if g.n == 0 || v > g.max {
		g.max = v
	}
	g.sum += v
	g.n++
}

type objAgg struct {
	object, kind string
	gauges       map[string]*gaugeAgg
	counters     map[string]float64
}

// valAgg aggregates host samples into the MetricValues of one bucket.
type valAgg struct {
	gauges   map[string]*gaugeAgg
	counters map[string]float64
	objects  map[string]*objAgg
	order    []string
}

func newValAgg() *valAgg {
	return &valAgg{gauges: map[string]*gaugeAgg{}, counters: map[string]float64{}, objects: map[string]*objAgg{}}
}

func (v *valAgg) reset() {
	clear(v.gauges)
	clear(v.counters)
	clear(v.objects)
	v.order = v.order[:0]
}

func (v *valAgg) add(s *sample) {
	for k, x := range s.gauges {
		g := v.gauges[k]
		if g == nil {
			g = &gaugeAgg{}
			v.gauges[k] = g
		}
		g.add(x)
	}
	for k, x := range s.counters {
		v.counters[k] += x
	}
	for _, o := range s.objects {
		key := o.kind + "\x00" + o.object
		a := v.objects[key]
		if a == nil {
			if len(v.objects) >= 48 {
				continue
			}
			a = &objAgg{object: o.object, kind: o.kind, gauges: map[string]*gaugeAgg{}, counters: map[string]float64{}}
			v.objects[key] = a
			v.order = append(v.order, key)
		}
		for k, x := range o.gauges {
			g := a.gauges[k]
			if g == nil {
				g = &gaugeAgg{}
				a.gauges[k] = g
			}
			g.add(x)
		}
		for k, x := range o.counters {
			a.counters[k] += x
		}
	}
}

func metricValues(g map[string]*gaugeAgg, c map[string]float64) cm.MetricValues {
	var out cm.MetricValues
	if len(g) > 0 {
		out.Gauges = map[string]cm.GaugeStats{}
		for k, x := range g {
			out.Gauges[k] = cm.GaugeStats{Avg: x.sum / float64(x.n), Min: x.min, Max: x.max}
		}
	}
	if len(c) > 0 {
		out.Counters = map[string]float64{}
		for k, x := range c {
			out.Counters[k] = x
		}
	}
	return out
}

func (v *valAgg) values() (cm.MetricValues, []cm.ObjectValues) {
	var objs []cm.ObjectValues
	for _, k := range v.order {
		o := v.objects[k]
		objs = append(objs, cm.ObjectValues{Object: o.object, Kind: o.kind, Values: metricValues(o.gauges, o.counters)})
	}
	return metricValues(v.gauges, v.counters), objs
}
