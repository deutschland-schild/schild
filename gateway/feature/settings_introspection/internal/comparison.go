package internal

import (
	"slices"
	"strings"
)

// meantToDiffer are the settings and whole modules that every gateway has for itself. cluster has
// the same list for its hash, by the names of the JSON: notComparedSettings and
// notComparedModules in its status.go.
var meantToDiffer = []string{"node_name", "data_dir", "health",
	"bots.robots_upstream", "metrics", "cluster", "cluster.advertise", "cluster.allow_public_listen",
	"agent_api.*", "audit_log.*", "dashboard.*", "export.*", "integration_api.*", "server_check.*"}

func (n settingName) meantToDiffer() bool {
	switch n.Area {
	case areaSchild:
		return slices.Contains(meantToDiffer, n.Path) || slices.Contains(meantToDiffer, moduleOf(n.Path)+".*")
	case areaCaddy:
		return n.Path == "listen"
	}
	return false
}

// comparison says how a setting stands on the gateways that told theirs.
type comparison string

const (
	same    comparison = "same"
	differs comparison = "differs"
	// otherSource: the same value, but only some have it from the Caddyfile. A change in the
	// dashboard would reach only the rest.
	otherSource comparison = "other_source"
)

// comparedSetting is one setting on every gateway.
type comparedSetting struct {
	settingName
	Comparison comparison `json:"comparison"`
	// MeantToDiffer: every gateway has its own, as with node_name.
	MeantToDiffer bool             `json:"meant_to_differ"`
	Values        []valueOnGateway `json:"values"`
}

type valueOnGateway struct {
	Gateway string `json:"gateway"` // its id
	Value   string `json:"value"`   // "" for none
	Hidden  bool   `json:"hidden"`
	// Source is empty on a gateway that does not have the setting at all.
	Source source `json:"source,omitempty"`

	digest string
}

// compare puts the settings of all gateways side by side, in the order in which they are first
// found. A gateway that did not tell its settings, or not its sites, has no value there.
func compare(gateways []gateway) []comparedSetting {
	compared := []comparedSetting{}
	place := map[settingName]int{}
	of := make([]map[settingName]setting, len(gateways))
	for i, g := range gateways {
		of[i] = map[settingName]setting{}
		for _, one := range g.Settings {
			of[i][one.settingName] = one
			if _, found := place[one.settingName]; !found {
				place[one.settingName] = len(compared)
				compared = append(compared, comparedSetting{settingName: one.settingName,
					MeantToDiffer: one.meantToDiffer()})
			}
		}
	}
	for n := range compared {
		c := &compared[n]
		for i, g := range gateways {
			if g.State != stateKnown || c.Area.ofSites() && !g.SitesKnown {
				continue
			}
			one := of[i][c.settingName]
			c.Values = append(c.Values, valueOnGateway{Gateway: g.ID, Value: one.Value, Hidden: one.Hidden, Source: one.Source, digest: one.HiddenDigest})
		}
		c.Comparison = comparisonOf(c.Values)
	}
	slices.SortStableFunc(compared, func(a, b comparedSetting) int {
		return strings.Compare(string(a.Area)+"\x00"+a.Place, string(b.Area)+"\x00"+b.Place)
	})
	return compared
}

func comparisonOf(values []valueOnGateway) comparison {
	inCaddyfile := 0
	for _, v := range values {
		if v.Value != values[0].Value || v.Hidden != values[0].Hidden || v.digest != values[0].digest {
			return differs
		}
		if v.Source == fromCaddyfile {
			inCaddyfile++
		}
	}
	if inCaddyfile > 0 && inCaddyfile < len(values) {
		return otherSource
	}
	return same
}
