package cluster

// ProvidesLocalRulesText is a module with rules the operator wrote for this gateway. They are not
// shared: every gateway has its files. The group compares them, so that the dashboard can say
// when the gateways run different ones (hint cluster_config_drift).
type ProvidesLocalRulesText interface {
	// LocalRulesText is the text of the rules that run, empty without any.
	LocalRulesText() string
}

// NoLocalRules stands for a build without such a module.
var NoLocalRules ProvidesLocalRulesText = noLocalRules{}

type noLocalRules struct{}

func (noLocalRules) LocalRulesText() string { return "" }

var _ ProvidesLocalRulesText = noLocalRules{}
