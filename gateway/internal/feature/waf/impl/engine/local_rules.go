package engine

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// LocalRuleKind classifies one operator rule (with its chained rules).
type LocalRuleKind struct {
	// Blocking: deny, block or drop.
	Blocking bool
	// Exception: not blocking, and the rule tunes the WAF instead of
	// detecting something: a ctl: action (ruleRemoveById,
	// ruleRemoveTargetById, ruleEngine, …) or allow anywhere in the chain, a
	// SecAction (it matches every request), or a rule whose only effect is
	// setvar on variables other than an anomaly score (CRS exclusion
	// switches). Such a rule is no finding: it never counts as a WAF hit for
	// waf_repeat or a request shape. nolog
	// says nothing either way: a rule with deny,
	// block or drop is a detection with or without nolog, and so is a pass
	// rule that raises an anomaly score or only logs.
	Exception bool
}

var (
	ruleIDRe         = regexp.MustCompile(`\bid:'?(\d+)`)
	blockingActionRe = regexp.MustCompile(`[",]\s*(deny|block|drop)\s*[,"']`)
	chainActionRe    = regexp.MustCompile(`[",]\s*chain\s*[,"']`)
	tuningActionRe   = regexp.MustCompile(`\bctl:|[",]\s*allow(:[a-z]+)?\s*[,"']`)
	setvarRe         = regexp.MustCompile(`\bsetvar:'?([^,"']+)`)
)

var (
	engineDirectiveRe = regexp.MustCompile(`(?i)^Sec(RuleEngine|RequestBodyAccess|RequestBodyLimit|RequestBodyNoFilesLimit|RequestBodyInMemoryLimit|RequestBodyLimitAction)\b`)
	includeRe         = regexp.MustCompile(`(?i)^Include\b`)
	engineCtlRe       = regexp.MustCompile(`(?i)\bctl\s*:\s*(ruleEngine|requestBodyAccess|requestBodyLimit)\b`)
)

// LocalRuleKinds classifies the operator rules by id. A chained rule's
// actions count for the rule that starts the chain (the chained lines carry
// no id). Continuation lines are joined first.
func LocalRuleKinds(text string) map[int]LocalRuleKind {
	type acc struct{ blocking, exception, action, setvar, score bool }
	out := map[int]LocalRuleKind{}
	cur, inChain := 0, false
	var a acc
	flush := func() {
		if cur != 0 {
			tuning := a.exception || a.action || (a.setvar && !a.score)
			out[cur] = LocalRuleKind{Blocking: a.blocking, Exception: !a.blocking && tuning}
		}
	}
	joined := strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(joined, "\n") {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "SecRule") && !strings.HasPrefix(l, "SecAction") {
			continue
		}
		m := ruleIDRe.FindStringSubmatch(l)
		switch {
		case m != nil:
			flush()
			cur, _ = strconv.Atoi(m[1])
			a = acc{action: strings.HasPrefix(l, "SecAction")}
		case inChain && cur != 0:
			// chained rule of cur
		default:
			inChain = false
			continue
		}
		a.blocking = a.blocking || blockingActionRe.MatchString(l)
		a.exception = a.exception || tuningActionRe.MatchString(l)
		for _, sv := range setvarRe.FindAllStringSubmatch(l, -1) {
			a.setvar = true
			if strings.Contains(strings.ToLower(sv[1]), "anomaly_score") {
				a.score = true
			}
		}
		inChain = chainActionRe.MatchString(l)
	}
	flush()
	return out
}

// checkEngineSettings refuses operator SecLang that takes the rule engine or
// the request body away from schild. The gate forwards the body Coraza has
// buffered: with the engine or the body access off (for every request or,
// with ctl:, for one), Coraza buffers nothing, the hard limits never see the
// body and the backend gets an empty one. The mode is schild's setting, and
// the body limits are too (limits of hot_path). Include is refused with
// them: an included file would pass this check and the checks of the id
// ranges unseen.
func checkEngineSettings(text string) error {
	joined := strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(joined, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if m := engineDirectiveRe.FindString(l); m != "" {
			return fmt.Errorf("%s is not allowed in operator rules: schild sets the rule engine and the request body limits itself (the state of the rules and the limits of hot_path)", m)
		}
		if includeRe.MatchString(l) {
			return fmt.Errorf("Include is not allowed in operator rules: schild checks every rule it loads, and a file outside the rules directory would go unchecked. Put the file into the rules directory instead")
		}
		if m := engineCtlRe.FindStringSubmatch(l); m != nil {
			return fmt.Errorf("ctl:%s is not allowed in operator rules: without the engine or the body schild could not pass the request body on. To leave a path out of the rules, add an exception in the dashboard or use ctl:ruleRemoveByTag=OWASP_CRS", m[1])
		}
	}
	return nil
}
