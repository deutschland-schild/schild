package internal

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/dashboard"
	"github.com/deutschland-schild/schild/gateway/feature/settings_introspection"
)

// SettingsIntrospectionService lists the settings of this gateway and compares them with those of
// the others:
//
//   - RecordAppliedConfig keeps what may be shown of the sites
//   - settingsHere is the list of this gateway
//   - GroupExchanges answers the others with it, and allGateways asks them for theirs
type SettingsIntrospectionService struct {
	// dependencies
	core       modules.SchildCore
	listModule ListModule

	// of Connect
	cluster    cluster.Cluster
	localRules cluster.ProvidesLocalRulesText
	changeable []settings_introspection.ProvidesSettingsIntrospection

	// state
	others *OtherGateways
	// sites is nil until the config applies, and when schild does not know them.
	sites atomic.Pointer[[]setting]
}

func NewSettingsIntrospectionService(core modules.SchildCore, listModule ListModule, others *OtherGateways) *SettingsIntrospectionService {
	return &SettingsIntrospectionService{core: core, listModule: listModule, others: others}
}

func (s *SettingsIntrospectionService) Connect(builtModules modules.BuiltModules) (err error) {
	s.changeable = builtModules.FindAll[settings_introspection.ProvidesSettingsIntrospection]()
	if s.cluster, err = builtModules.FindOrAbsent(cluster.Alone); err != nil {
		return err
	}
	s.localRules, err = builtModules.FindOrAbsent(cluster.NoLocalRules)
	return err
}

func (*SettingsIntrospectionService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*SettingsIntrospectionService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (*SettingsIntrospectionService) Start() {}

func (*SettingsIntrospectionService) Stop() {}

// RecordAppliedConfig keeps what may be shown of the sites. The config can hold secrets, so
// nothing else of it stays, and an error names no part of it.
func (s *SettingsIntrospectionService) RecordAppliedConfig(_ context.Context, applied modules.AppliedConfig) error {
	if s.core.OwnSites {
		return nil
	}
	sites, err := settingsOfCaddy(applied.Content)
	if err != nil {
		return err
	}
	s.sites.Store(&sites)
	return nil
}

// settingsHere is the list of this gateway.
func (s *SettingsIntrospectionService) settingsHere() (settingsOfGateway, error) {
	var changeable []settings_introspection.IntrospectedSetting
	for _, m := range s.changeable {
		changeable = append(changeable, m.SettingsIntrospection().Settings...)
	}
	all, err := settingsOfSchild(s.core.SettingsJSON(), s.listModule, changeable)
	if err != nil {
		return settingsOfGateway{}, err
	}
	if rules := s.localRules.LocalRulesText(); rules != "" {
		raw, _ := json.Marshal(rules) // a string
		all = append(all, hiddenSetting(settingName{Area: areaRules, Path: "rules.d"}, raw, fromCaddyfile))
	}
	sites := s.sites.Load()
	if sites != nil {
		all = append(all, *sites...)
	}
	key := s.cluster.Identity().HashKey
	for i := range all {
		all[i] = all[i].withDigest(key)
	}
	return settingsOfGateway{SitesKnown: sites != nil, Settings: all}, nil
}

var (
	_ modules.SchildService                = (*SettingsIntrospectionService)(nil)
	_ modules.ConnectsToOthers             = (*SettingsIntrospectionService)(nil)
	_ modules.RecordsAppliedConfig         = (*SettingsIntrospectionService)(nil)
	_ cluster.ProvidesGroupExchanges       = (*SettingsIntrospectionService)(nil)
	_ dashboard.ProvidesDashboardEndpoints = (*SettingsIntrospectionService)(nil)
)
