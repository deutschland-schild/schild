package hot_path

// RulesSwitch answers for the rules in a build without the module schild.waf.
type RulesSwitch interface {
	// RulesOff: the operator switched every rule repository off. Only then do requests pass
	// that nobody inspects. The hot path asks for each request.
	RulesOff() bool
}

// NoRulesSwitch stands for a build where nobody knows: no request passes uninspected.
var NoRulesSwitch RulesSwitch = noRulesSwitch{}

type noRulesSwitch struct{}

func (noRulesSwitch) RulesOff() bool { return false }
