package host_sampler

import (
	cm "github.com/deutschland-schild/schild/contract/monitoring"
)

// HostValues aggregates host samples into the MetricValues of one bucket.
type HostValues struct {
	gauges   map[string]*gaugeValues
	counters map[string]float64
	objects  map[string]*hostObjectValues
	order    []string
}

type hostObjectValues struct {
	object, kind string
	gauges       map[string]*gaugeValues
	counters     map[string]float64
}

type gaugeValues struct {
	sum, min, max float64
	n             int
}

func (g *gaugeValues) add(v float64) {
	if g.n == 0 || v < g.min {
		g.min = v
	}
	if g.n == 0 || v > g.max {
		g.max = v
	}
	g.sum += v
	g.n++
}

func NewHostValues() *HostValues {
	return &HostValues{gauges: map[string]*gaugeValues{}, counters: map[string]float64{}, objects: map[string]*hostObjectValues{}}
}

func (v *HostValues) Reset() {
	clear(v.gauges)
	clear(v.counters)
	clear(v.objects)
	v.order = v.order[:0]
}

func (v *HostValues) Add(s *HostSample) {
	for k, x := range s.Gauges {
		g := v.gauges[k]
		if g == nil {
			g = &gaugeValues{}
			v.gauges[k] = g
		}
		g.add(x)
	}
	for k, x := range s.Counters {
		v.counters[k] += x
	}
	for _, o := range s.Objects {
		key := o.Kind + "\x00" + o.Object
		a := v.objects[key]
		if a == nil {
			if len(v.objects) >= 48 {
				continue
			}
			a = &hostObjectValues{object: o.Object, kind: o.Kind, gauges: map[string]*gaugeValues{}, counters: map[string]float64{}}
			v.objects[key] = a
			v.order = append(v.order, key)
		}
		for k, x := range o.gauges {
			g := a.gauges[k]
			if g == nil {
				g = &gaugeValues{}
				a.gauges[k] = g
			}
			g.add(x)
		}
		for k, x := range o.counters {
			a.counters[k] += x
		}
	}
}

func metricValues(g map[string]*gaugeValues, c map[string]float64) cm.MetricValues {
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

func (v *HostValues) Values() (cm.MetricValues, []cm.ObjectValues) {
	var objs []cm.ObjectValues
	for _, k := range v.order {
		o := v.objects[k]
		objs = append(objs, cm.ObjectValues{Object: o.object, Kind: o.kind, Values: metricValues(o.gauges, o.counters)})
	}
	return metricValues(v.gauges, v.counters), objs
}
