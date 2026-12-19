package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deutschland-schild/schild/gateway/internal/auditlog"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/management/agentapi"
	"github.com/deutschland-schild/schild/gateway/internal/management/dashboard"
	"github.com/deutschland-schild/schild/gateway/internal/eventlog"
	"github.com/deutschland-schild/schild/gateway/internal/store"
)

// Rule exceptions agents, the operator and portals set (ADR-0006, ADR-0004, ADR-0006,
// ADR-0006). They live in schild.db, next to the operator's rules.d, and never
// in a file of it.
//
// An exception is known by its key: the hash of the website, path, target
// and repository it holds for (contractapi.ExceptionKey). The rules are
// what it holds. The store keeps one grant per rule, and a group shares
// each grant as an entry of its own (exceptionCodec), so no gateway picks
// an identity: the same request on two gateways is the same entries, two
// requests for one value add their rules, and a removal removes the rules
// it names. Nothing here settles two exceptions against each other.
//
// The SecRule id of the rule a gateway generates for an exception is a
// number of that gateway alone (exceptionNumbers).
const (
	// ruleExceptionsKey is the store row of the grants.
	ruleExceptionsKey = "rule_exceptions_v3"
	// ruleExceptionsV2Key is the row of 0.1.0-alpha.15 and before: a list
	// of exceptions, each under a SecRule id its gateway picked. This build
	// takes it over once (takeExceptionsV2) and leaves the row as it is.
	// Gateways of the older build still share it with each other; this one
	// neither hands it over nor takes it (retiredSettings).
	ruleExceptionsV2Key = "rule_exceptions_v2"
	// exceptionNumbersKey is the row of the SecRule ids, per node
	// (contract.PerNodeSettings).
	exceptionNumbersKey = "rule_exception_numbers_v1"
)

// retiredSettings are things of class settings this build does not share.
var retiredSettings = map[string]bool{ruleExceptionsV2Key: true}

// exceptionNumbers are the SecRule ids this gateway gave the rules it
// generates for its exceptions: one of ExceptionIDMin..ExceptionIDMax per
// key, kept while the exception stands. A new exception takes the next
// number that is free, counting up and around, so the number of a removed
// exception is not given to another one soon and a line of a log that names
// a number leads to the exception it meant, on this gateway.
type exceptionNumbers struct {
	// TookV2: the exceptions of rule_exceptions_v2 were taken over.
	TookV2  bool           `json:"took_v2"`
	Next    int            `json:"next"`
	Numbers map[string]int `json:"numbers"`
}

// with returns the numbers for exactly these keys: what a key has stays,
// a key that is gone gives its number up, a new key takes the next free.
func (n exceptionNumbers) with(keys []string) (exceptionNumbers, error) {
	out := exceptionNumbers{TookV2: n.TookV2, Next: n.Next, Numbers: make(map[string]int, len(keys))}
	used := map[int]bool{}
	for _, k := range keys {
		if id, ok := n.Numbers[k]; ok && id >= contractapi.ExceptionIDMin && id <= contractapi.ExceptionIDMax && !used[id] {
			out.Numbers[k], used[id] = id, true
		}
	}
	const span = contractapi.ExceptionIDMax - contractapi.ExceptionIDMin + 1
	if len(keys) > span {
		return n, fmt.Errorf("more than %d rule exceptions", span)
	}
	for _, k := range slices.Sorted(slices.Values(keys)) {
		if _, ok := out.Numbers[k]; ok {
			continue
		}
		id := out.Next
		if id < contractapi.ExceptionIDMin || id > contractapi.ExceptionIDMax {
			id = contractapi.ExceptionIDMin
		}
		for used[id] {
			if id++; id > contractapi.ExceptionIDMax {
				id = contractapi.ExceptionIDMin
			}
		}
		out.Numbers[k], used[id] = id, true
		out.Next = id + 1
	}
	return out, nil
}

func (n exceptionNumbers) same(o exceptionNumbers) bool {
	return n.TookV2 == o.TookV2 && n.Next == o.Next && maps.Equal(n.Numbers, o.Numbers)
}

// numbered reads grants as exceptions and gives each the SecRule id of
// this gateway.
func (n exceptionNumbers) numbered(grants []contractapi.ExceptionGrant) ([]contractapi.RuleException, exceptionNumbers, error) {
	view := contractapi.ExceptionsOf(grants)
	keys := make([]string, len(view))
	for i, x := range view {
		keys[i] = x.Key
	}
	next, err := n.with(keys)
	if err != nil {
		return nil, n, err
	}
	for i := range view {
		view[i].RuleNumber = next.Numbers[view[i].Key]
	}
	return view, next, nil
}

// exceptionTargets are the SecRule ids an exception takes the target off: a
// CRS rule, or every group of a crowdsec rule as an id range (ADR-0004).
func exceptionTargets(x contractapi.RuleException) []string {
	if x.Repository != rules.RepoCrowdsec {
		return x.Rules
	}
	out := make([]string, len(x.Rules))
	for i, id := range x.Rules {
		n, _ := strconv.Atoi(id)
		out[i] = fmt.Sprintf("%d-%d", n, n+crowdsec.MaxGroups-1)
	}
	return out
}

func renderRuleExceptions(xs []contractapi.RuleException) (string, error) {
	var b strings.Builder
	for _, x := range xs {
		rule, err := websites.RuleExceptionRule(websites.RuleExceptionInput{Hosts: x.Hosts, Path: x.Path, Target: x.Target, Rules: exceptionTargets(x), ID: x.RuleNumber,
			SplitArgs: x.Repository == rules.RepoCrowdsec})
		if err != nil {
			return "", err
		}
		b.WriteString(rule)
	}
	return b.String(), nil
}

// exceptionV2 is one exception as rule_exceptions_v2 holds it.
type exceptionV2 struct {
	ID         int      `json:"id"`
	Website    string   `json:"website"`
	Hosts      []string `json:"hosts"`
	Path       string   `json:"path"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Rules      []string `json:"rules"`
	Reason     string   `json:"reason"`
	SetBy      string   `json:"set_by"`
	TokenID    string   `json:"token_id"`
	TokenLabel string   `json:"token_label"`
	Created    string   `json:"created"`
}

// takeExceptionsV2 puts the exceptions of rule_exceptions_v2 into the
// grants, once per gateway: every rule of every exception becomes a grant
// with the reason, author and time of that exception. What comes out
// depends on the old list alone, so every gateway of a group that held the
// same list makes the same grants, and the group holds each once.
//
// Two old exceptions for the same value (set twice at the same moment, or
// with different rules) become one exception with the rules of both; a rule
// both held keeps the older of the two. An exception keeps its SecRule id
// on this gateway, the lowest one when two became one, so a number in a
// log from before the upgrade still names it here.
func takeExceptionsV2(raw []byte, grants []contractapi.ExceptionGrant, nums exceptionNumbers) ([]contractapi.ExceptionGrant, exceptionNumbers, int, error) {
	var old []exceptionV2
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &old); err != nil {
			return grants, nums, 0, err
		}
	}
	slices.SortStableFunc(old, func(a, b exceptionV2) int { return a.ID - b.ID })
	at := map[string]int{}
	for i, g := range grants {
		at[contractapi.GrantEntryKey(g.Key, g.Rule)] = i
	}
	out := nums
	out.TookV2 = true
	out.Numbers = maps.Clone(nums.Numbers)
	if out.Numbers == nil {
		out.Numbers = map[string]int{}
	}
	taken := map[int]bool{}
	for _, id := range out.Numbers {
		taken[id] = true
	}
	skipped := 0
	for _, x := range old {
		key := contractapi.ExceptionKey(x.Website, x.Path, x.Target, x.Repository)
		if x.SetBy == "" {
			x.SetBy = contractapi.SetByAgent // stored before ADR-0006: only agents set exceptions
		}
		for _, rule := range x.Rules {
			g := contractapi.ExceptionGrant{Key: key, Rule: rule, Website: x.Website, Hosts: x.Hosts, Path: x.Path, Target: x.Target, Repository: x.Repository,
				Reason: x.Reason, SetBy: x.SetBy, TokenID: x.TokenID, TokenLabel: x.TokenLabel, Created: x.Created}
			if !contractapi.ValidGrant(g) {
				skipped++
				continue
			}
			k := contractapi.GrantEntryKey(key, rule)
			if i, ok := at[k]; !ok {
				at[k] = len(grants)
				grants = append(grants, g)
			} else if g.Created < grants[i].Created {
				grants[i] = g
			}
		}
		if x.ID < contractapi.ExceptionIDMin || x.ID > contractapi.ExceptionIDMax {
			continue
		}
		// New exceptions are numbered past every number of before, also
		// one that is not kept: a log from before the upgrade names it.
		if x.ID >= out.Next {
			out.Next = x.ID + 1
		}
		if _, ok := out.Numbers[key]; !ok && !taken[x.ID] {
			out.Numbers[key], taken[x.ID] = x.ID, true
		}
	}
	return grants, out, skipped, nil
}

// readExceptionGrants parses the stored grants. A grant that is none (a
// row written by hand, or by a build that knows more) is left out and
// counted.
func readExceptionGrants(raw []byte) (grants []contractapi.ExceptionGrant, dropped int, err error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, 0, nil
	}
	var all []contractapi.ExceptionGrant
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	for _, g := range all {
		k := contractapi.GrantEntryKey(g.Key, g.Rule)
		if !contractapi.ValidGrant(g) || seen[k] {
			dropped++
			continue
		}
		seen[k] = true
		grants = append(grants, g)
	}
	return grants, dropped, nil
}

// loadRuleExceptions reads the stored exceptions at start and returns their
// text. A gateway that starts with this build for the first time takes over
// the exceptions of rule_exceptions_v2.
func (a *App) loadRuleExceptions(ctx context.Context) (string, error) {
	get := func(key string) ([]byte, error) {
		raw, err := a.Store.Get(ctx, key)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return raw, err
	}
	var nums exceptionNumbers
	rawNums, err := get(exceptionNumbersKey)
	if err != nil {
		return "", fmt.Errorf("rule exceptions: %w", err)
	}
	if len(rawNums) > 0 {
		if err := json.Unmarshal(rawNums, &nums); err != nil {
			// The numbers are given anew. The exceptions of v2 are in the
			// grants already when this row was ever written.
			a.log.Warn("rule exceptions: the numbers of the generated rules were not read, they are given anew", "err", err)
			nums = exceptionNumbers{TookV2: true}
		}
	}
	rawGrants, err := get(ruleExceptionsKey)
	if err != nil {
		return "", fmt.Errorf("rule exceptions: %w", err)
	}
	grants, dropped, err := readExceptionGrants(rawGrants)
	if err != nil {
		return "", fmt.Errorf("rule exceptions: %w", err)
	}
	if dropped > 0 {
		a.log.Warn("rule exceptions: stored entries that are no grant of a rule exception are not in force", "entries", dropped)
	}
	before, took, hadV2 := len(grants), false, false
	if !nums.TookV2 {
		rawV2, err := get(ruleExceptionsV2Key)
		if err != nil {
			return "", fmt.Errorf("rule exceptions: %w", err)
		}
		var skipped int
		if grants, nums, skipped, err = takeExceptionsV2(rawV2, grants, nums); err != nil {
			return "", fmt.Errorf("rule exceptions of %s: %w", ruleExceptionsV2Key, err)
		}
		took, hadV2 = true, len(bytes.TrimSpace(rawV2)) > 0
		if len(rawV2) > 0 {
			a.log.Info("rule exceptions: took over the exceptions of the earlier format; they are addressed by their key now", "rules", len(grants)-before, "skipped", skipped)
		}
	}
	view, next, err := nums.numbered(grants)
	if err != nil {
		return "", fmt.Errorf("rule exceptions: %w", err)
	}
	// Also when the count stays: a grant of v2 may have replaced a later one.
	if took && (hadV2 || len(grants) > before) {
		raw, err := json.Marshal(grants)
		if err == nil {
			err = a.Store.Put(ctx, ruleExceptionsKey, raw)
		}
		if err != nil {
			return "", fmt.Errorf("rule exceptions: %w", err)
		}
	}
	// The grants are stored first: a start that ends between the two writes
	// takes the exceptions of v2 over again, into grants that hold them.
	if !next.same(nums) || took {
		if err := a.putExceptionNumbers(ctx, next); err != nil {
			return "", fmt.Errorf("rule exceptions: %w", err)
		}
	}
	a.grants, a.exceptions, a.exceptionNums = grants, view, next
	return renderRuleExceptions(view)
}

func (a *App) putExceptionNumbers(ctx context.Context, n exceptionNumbers) error {
	if n.Numbers == nil {
		n.Numbers = map[string]int{}
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return a.Store.Put(ctx, exceptionNumbersKey, raw)
}

// keepExceptionNumbers stores the numbers in force again after a change of
// the grants was refused: the numbers go to the store before the grants, and
// an exception that stands keeps its number over a restart (ADR-0006). It runs
// under exceptionsMu.
func (a *App) keepExceptionNumbers(ctx context.Context, wrote bool) {
	if !wrote {
		return
	}
	if err := a.putExceptionNumbers(ctx, a.exceptionNums); err != nil {
		a.log.Error("rule exceptions: the numbers of a refused change stay stored; an exception may have another number after a restart", "err", err)
	}
}

func (a *App) listRuleExceptions(context.Context) []contractapi.RuleException {
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	return append([]contractapi.RuleException{}, a.exceptions...)
}

// exceptionOf returns the exception of a key among xs.
func exceptionOf(xs []contractapi.RuleException, key string) (contractapi.RuleException, bool) {
	i := slices.IndexFunc(xs, func(x contractapi.RuleException) bool { return x.Key == key })
	if i < 0 {
		return contractapi.RuleException{}, false
	}
	return xs[i], true
}

// applyRuleExceptions swaps the WAF, then stores. It runs under exceptionsMu. A
// build that fails leaves the running rules, a store that fails takes the swap back.
func (a *App) applyRuleExceptions(ctx context.Context, next []contractapi.ExceptionGrant, entries func(o auditlog.Origin) []auditlog.Entry) error {
	view, nums, err := a.exceptionNums.numbered(next)
	var text string
	if err == nil {
		text, err = renderRuleExceptions(view)
	}
	if err != nil {
		return &agentapi.ErrExceptionRefused{Code: contractapi.CodeExceptionRefused, Status: http.StatusConflict, Detail: err.Error()}
	}
	if _, err := a.Composer.SetExceptions(text); err != nil {
		a.log.Error("rule exception refused, the running rules stay", "err", err)
		return &agentapi.ErrExceptionRefused{Code: contractapi.CodeExceptionRefused, Status: http.StatusConflict, Detail: "The rules did not build, the running rules stay. An id in rules.d may overlap 1900000 to 1999999."}
	}
	if next == nil {
		next = []contractapi.ExceptionGrant{}
	}
	raw, err := json.Marshal(next)
	wrote := false
	if err == nil && !nums.same(a.exceptionNums) {
		wrote = true
		// The numbers first: a number the grants do not use is given up at
		// the next change, a grant without a number would get another one
		// at the next start.
		err = a.putExceptionNumbers(ctx, nums)
	}
	if err == nil {
		err = a.putAudited(ctx, ruleExceptionsKey, raw, entries)
	}
	if err != nil {
		a.keepExceptionNumbers(ctx, wrote)
		if old, rerr := renderRuleExceptions(a.exceptions); rerr == nil {
			_, _ = a.Composer.SetExceptions(old)
		}
		return err
	}
	a.grants, a.exceptions, a.exceptionNums = next, view, nums
	return nil
}

// exceptionState is what rule_exception.set and rule_exception.remove record
// of an exception.
func exceptionState(x contractapi.RuleException) map[string]any {
	return map[string]any{"path": x.Path, "target": x.Target, "repository": x.Repository, "rules": x.Rules}
}

// exceptionEntry is the entry of an exception that is set or removed, named
// by its key. The reason is the one the caller gave with the change. before
// and after are the exception before and after it; ok false: there was, or
// is, none.
func exceptionEntry(action string, key, website, reason string, before, after contractapi.RuleException, was, is bool) func(o auditlog.Origin) []auditlog.Entry {
	var b, af any
	if was {
		b = exceptionState(before)
	}
	if is {
		af = exceptionState(after)
	}
	return func(o auditlog.Origin) []auditlog.Entry {
		if o.Reason == "" {
			o.Reason = reason
		}
		return one(action, key, website, b, af)(o)
	}
}

// exceptionActor names who writes: an agent with its token, or the operator in
// the dashboard, which has none (ADR-0006).
func exceptionActor(tokenID string) string {
	if tokenID == "" {
		return contractapi.SetByDashboard
	}
	return contractapi.SetByAgent
}

func (a *App) createRuleException(ctx context.Context, req contractapi.ExceptionRequest, tokenID, label string) (contractapi.RuleException, error) {
	return a.createRuleExceptionBy(ctx, req, exceptionActor(tokenID), tokenID, label)
}

// createRuleExceptionBy sets an exception for an actor: agent with its
// token, dashboard without, or integration (ADR-0009) with the portal key. A
// portal sets at most integration.MaxExceptionsPerWebsite per website.
//
// The request names a value (website, path, target, repository) and rules.
// A value that has an exception gets the rules it does not hold yet, each
// with the reason and author of this request; a request that names nothing
// new is answered with the exception as it stands and sets nothing. So the
// same request sent twice, to one gateway or to two, ends as one exception.
func (a *App) createRuleExceptionBy(ctx context.Context, req contractapi.ExceptionRequest, actor, tokenID, label string) (contractapi.RuleException, error) {
	w, ok := a.Sites.View().Website(req.Website)
	if !ok {
		return contractapi.RuleException{}, &agentapi.ErrExceptionRefused{Code: "not_found", Status: http.StatusNotFound, Detail: "No website with this id, see schild_websites."}
	}
	if len(w.Hosts) == 0 {
		return contractapi.RuleException{}, &agentapi.ErrExceptionRefused{Code: contractapi.CodeWebsiteNoHosts, Status: http.StatusConflict, Detail: "This website has no hosts, an exception would hold for every website of the gateway."}
	}
	for _, id := range req.Rules {
		if !a.Repos.HasRule(req.Repository, id) {
			return contractapi.RuleException{}, &agentapi.ErrExceptionRefused{Code: contractapi.CodeUnknownRule, Status: http.StatusBadRequest,
				Detail: fmt.Sprintf("Rule %s of repository %s does not run on this gateway, see listAgentRules.", id, req.Repository)}
		}
	}
	key := contractapi.ExceptionKey(w.ID, req.Path, req.Target, req.Repository)
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	now := time.Now().UTC()
	held, stands := exceptionOf(a.exceptions, key)
	var add []string
	for _, r := range slices.Sorted(slices.Values(req.Rules)) {
		if !slices.Contains(held.Rules, r) && !slices.Contains(add, r) {
			add = append(add, r)
		}
	}
	if len(add) == 0 {
		return a.exceptionFor(actor, held), nil
	}
	if actor == contractapi.SetByIntegration {
		// The exceptions of the website this API set a rule of.
		own := map[string]bool{}
		for _, g := range a.grants {
			if g.Website == w.ID && g.SetBy == actor {
				own[g.Key] = true
			}
		}
		if !own[key] && len(own) >= integration.MaxExceptionsPerWebsite {
			return contractapi.RuleException{}, &agentapi.ErrExceptionRefused{Code: integration.CodeExceptionCap, Status: http.StatusConflict,
				Detail: fmt.Sprintf("This website holds %d exceptions set through this API. Remove one first.", integration.MaxExceptionsPerWebsite)}
		}
	}
	if !stands && len(a.exceptions) >= contractapi.MaxExceptions {
		return contractapi.RuleException{}, &agentapi.ErrExceptionRefused{Code: contractapi.CodeExceptionCap, Status: http.StatusConflict, Detail: fmt.Sprintf("This gateway keeps at most %d exceptions.", contractapi.MaxExceptions)}
	}
	if len(a.grants)+len(add) > contractapi.MaxExceptionGrants {
		return contractapi.RuleException{}, &agentapi.ErrExceptionRefused{Code: contractapi.CodeExceptionCap, Status: http.StatusConflict,
			Detail: fmt.Sprintf("The exceptions of this gateway hold %d rules, and all of them together hold at most %d.", len(a.grants), contractapi.MaxExceptionGrants)}
	}
	next := slices.Clone(a.grants)
	for _, r := range add {
		next = append(next, contractapi.ExceptionGrant{Key: key, Rule: r, Website: w.ID, Hosts: w.Hosts, Path: req.Path, Target: req.Target, Repository: req.Repository,
			Reason: req.Reason, SetBy: actor, TokenID: tokenID, TokenLabel: label, Created: now.Format(time.RFC3339)})
	}
	after, _ := exceptionOf(contractapi.ExceptionsOf(next), key)
	if err := a.applyRuleExceptions(ctx, next, exceptionEntry("rule_exception.set", key, w.ID, req.Reason, held, after, stands, true)); err != nil {
		return contractapi.RuleException{}, err
	}
	x, _ := exceptionOf(a.exceptions, key)
	set := x
	set.Rules = add
	a.emitRuleException(events.RuleExceptionSet, now, set, req.Reason, actor, tokenID, label, "rule exception set")
	return a.exceptionFor(actor, x), nil
}

// exceptionFor is an exception as an actor reads it. A portal reads the
// reason, author and time of what was set through its API when the
// exception holds such a rule (portalException); everyone else reads those
// of the oldest rule.
func (a *App) exceptionFor(actor string, x contractapi.RuleException) contractapi.RuleException {
	if actor == contractapi.SetByIntegration {
		return a.portalException(x)
	}
	return x
}

// portalException is an exception in the view of the integration API. When
// a rule of it was set through that API, the reason, author, token and time
// are those of the oldest such rule: the exception reads as set by a portal
// and removePortalException takes those rules out. Runs under exceptionsMu.
func (a *App) portalException(x contractapi.RuleException) contractapi.RuleException {
	var own []contractapi.ExceptionGrant
	for _, g := range a.grants {
		if g.Key == x.Key && g.SetBy == contractapi.SetByIntegration {
			own = append(own, g)
		}
	}
	if len(own) == 0 {
		return x
	}
	first := slices.MinFunc(own, func(a, b contractapi.ExceptionGrant) int {
		return cmp.Or(cmp.Compare(a.Created, b.Created), cmp.Compare(a.Rule, b.Rule))
	})
	x.Reason, x.SetBy, x.TokenID, x.TokenLabel, x.Created = first.Reason, first.SetBy, first.TokenID, first.TokenLabel, first.Created
	return x
}

// removeRuleException removes an exception, or with rules (ADR-0006) takes only
// those out: the exception stands with the others, under its key. Taking
// out every rule removes it. False for an unknown key or a rule the
// exception does not hold.
func (a *App) removeRuleException(ctx context.Context, key string, rules []string, reason, tokenID, label string) (bool, error) {
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	x, ok := exceptionOf(a.exceptions, key)
	if !ok {
		return false, nil
	}
	for _, r := range rules {
		if !slices.Contains(x.Rules, r) {
			return false, nil
		}
	}
	return a.removeGrantsLocked(ctx, x, func(g contractapi.ExceptionGrant) bool { return len(rules) == 0 || slices.Contains(rules, g.Rule) },
		reason, exceptionActor(tokenID), tokenID, label)
}

// removePortalException removes what the integration API (ADR-0009) set of an
// exception of one website: the rules set through it. Rules an agent or
// the operator set for the same value stay, and the exception stands with
// them. found is false for an unknown key and for an exception of another
// website: a portal cannot tell the two apart. own is false for an
// exception that holds no rule set through the API.
func (a *App) removePortalException(ctx context.Context, website, key, reason, keyID, label string) (found, own bool, err error) {
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	x, ok := exceptionOf(a.exceptions, key)
	if !ok || x.Website != website {
		return false, false, nil
	}
	ok, err = a.removeGrantsLocked(ctx, x, func(g contractapi.ExceptionGrant) bool { return g.SetBy == contractapi.SetByIntegration },
		reason, contractapi.SetByIntegration, keyID, label)
	return true, ok, err
}

// portalExceptions are the exceptions of one website, as a portal reads
// them (portalException).
func (a *App) portalExceptions(_ context.Context, website string) []contractapi.RuleException {
	a.exceptionsMu.Lock()
	defer a.exceptionsMu.Unlock()
	var out []contractapi.RuleException
	for _, x := range a.exceptions {
		if x.Website == website {
			out = append(out, a.portalException(x))
		}
	}
	return out
}

// removeGrantsLocked takes the grants of an exception that pick names out.
// False when it names none.
func (a *App) removeGrantsLocked(ctx context.Context, x contractapi.RuleException, pick func(g contractapi.ExceptionGrant) bool, reason, actor, tokenID, label string) (bool, error) {
	var next []contractapi.ExceptionGrant
	gone := x
	gone.Rules = nil
	for _, g := range a.grants {
		if g.Key == x.Key && pick(g) {
			gone.Rules = append(gone.Rules, g.Rule)
			continue
		}
		next = append(next, g)
	}
	if len(gone.Rules) == 0 {
		return false, nil
	}
	slices.Sort(gone.Rules)
	after, stands := exceptionOf(contractapi.ExceptionsOf(next), x.Key)
	if err := a.applyRuleExceptions(ctx, next, exceptionEntry("rule_exception.remove", x.Key, x.Website, reason, x, after, true, stands)); err != nil {
		return false, err
	}
	// An exception holds more rules than one request and one event name:
	// the removal is one event per MaxExceptionRules rules.
	now := time.Now().UTC()
	for part := range slices.Chunk(gone.Rules, contractapi.MaxExceptionRules) {
		gone.Rules = part
		a.emitRuleException(events.RuleExceptionRemoved, now, gone, reason, actor, tokenID, label, "rule exception removed")
	}
	return true, nil
}

// dashboardRefusal hands a refusal to the dashboard, which words it itself.
func dashboardRefusal(err error) error {
	var ref *agentapi.ErrExceptionRefused
	if errors.As(err, &ref) {
		return &dashboard.ExceptionRefused{Code: ref.Code, Status: ref.Status}
	}
	return err
}

func (a *App) emitRuleException(typ string, t time.Time, x contractapi.RuleException, reason, actor, tokenID, label, summary string) {
	a.Events.EmitWithID(msg.NewID(), typ, t, events.RuleExceptionChange{ID: x.RuleNumber, Key: x.Key, Website: x.Website, Path: x.Path, Target: x.Target, Repository: x.Repository, Rules: x.Rules,
		Actor: actor, TokenID: tokenID, TokenLabel: label, Reason: reason}, eventlog.Index{Summary: summary})
}
