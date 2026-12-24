package hot_path

// HasRulesSwitch answers for the rules in a build without a module that has an InspectStage.
type HasRulesSwitch interface {
	// RulesOff: the operator switched every rule repository off. Only then do requests pass
	// that nobody inspects. The hot path asks for each request.
	RulesOff() bool
}

// NoRulesSwitch stands for a build where nobody knows: no request passes uninspected.
var NoRulesSwitch HasRulesSwitch = noRulesSwitch{}

type noRulesSwitch struct{}

func (noRulesSwitch) RulesOff() bool { return false }
