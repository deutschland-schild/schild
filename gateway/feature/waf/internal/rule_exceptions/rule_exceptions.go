// Package rule_exceptions is the exceptions from rules that agents, the operator and portals set
// (ADR-0006, ADR-0004). They live in schild.db, next to the operator's rules.d, and never
// in a file of it.
//
// An exception is known by its key: the hash of the website, path, target
// and repository it holds for (contractapi.ExceptionKey). The rules are
// what it holds. The store keeps one grant per rule, and a group shares
// each grant as an entry of its own (NameExceptionGrant), so no gateway picks
// an identity: the same request on two gateways is the same entries, two
// requests for one value add their rules, and a removal removes the rules
// it names. Nothing here settles two exceptions against each other.
//
// The SecRule id of the rule a gateway generates for an exception is a
// number of that gateway alone (exceptionNumbers).
package rule_exceptions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
	"github.com/deutschland-schild/schild/contract/crowdsec"
	"github.com/deutschland-schild/schild/contract/events"
	"github.com/deutschland-schild/schild/contract/integration"
	"github.com/deutschland-schild/schild/contract/msg"
	"github.com/deutschland-schild/schild/contract/rules"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/audit_log"
	event_log "github.com/deutschland-schild/schild/gateway/feature/events"
	"github.com/deutschland-schild/schild/gateway/feature/storage/store"
	"github.com/deutschland-schild/schild/gateway/feature/waf/ruleset"
)

const (
	// RuleExceptionsKey is the row of schild.db with the grants. A group shares it.
	RuleExceptionsKey = "rule_exceptions_v3"
	// RuleExceptionsV2Key is the row of 0.1.0-alpha.15 and before: a list
	// of exceptions, each under a SecRule id its gateway picked. This build
	// takes it over once (takeExceptionsV2) and leaves the row as it is.
	// Gateways of the older build still share it with each other. This one
	// neither hands it over nor takes it.
	RuleExceptionsV2Key = "rule_exceptions_v2"
	// exceptionNumbersKey is the row of the SecRule ids, per node
	// (contract.PerNodeSettings).
	exceptionNumbersKey = "rule_exception_numbers_v1"
)

// RuleExceptions keeps the exceptions of one gateway, and puts them into its rules. It
// outlives a reload with the rules.
type RuleExceptions struct {
	options RuleExceptionsOptions

	// lock is held around a change.
	lock sync.Mutex
	// grants is what the store holds, exceptions the same read as
	// exceptions with the SecRule ids of this gateway (numbers).
	grants     []contractapi.ExceptionGrant
	exceptions []contractapi.RuleException
	numbers    exceptionNumbers
}

// RuleExceptionsOptions are what the exceptions need of the module and of others.
type RuleExceptionsOptions struct {
	Database *store.Store
	Events   event_log.EventLog
	Audit    audit_log.AuditLog
	Websites func() *modules.WebsitesOfConfig
	Log      *slog.Logger
	// Rules are asked after LoadExceptions only.
	Rules BuiltRules
}

// BuiltRules are the rules that run.
type BuiltRules interface {
	HasRule(repository rules.Repository, id string) bool
	// SetExceptions builds the rules with other exceptions, as SecLang. A build that fails
	// changes nothing.
	SetExceptions(text string) error
}

func NewRuleExceptions(o RuleExceptionsOptions) *RuleExceptions { return &RuleExceptions{options: o} }

// exceptionTargets are the SecRule ids an exception takes the target off: a
// CRS rule, or every group of a crowdsec rule as an id range (ADR-0004).
func exceptionTargets(x contractapi.RuleException) []string {
	if x.Repository != contractapi.ExceptionCrowdsec {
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
			SplitArgs: x.Repository == contractapi.ExceptionCrowdsec})
		if err != nil {
			return "", err
		}
		b.WriteString(rule)
	}
	return b.String(), nil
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

// LoadExceptions reads the stored exceptions at the start and returns their text, for the first build
// of the rules. A gateway that starts with this build for the first time takes over
// the exceptions of rule_exceptions_v2.
func (e *RuleExceptions) LoadExceptions(ctx context.Context) (string, error) {
	get := func(key string) ([]byte, error) {
		raw, err := e.options.Database.Get(ctx, key)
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
			e.options.Log.Warn("rule exceptions: the numbers of the generated rules were not read, they are given anew", "err", err)
			nums = exceptionNumbers{TookV2: true}
		}
	}
	rawGrants, err := get(RuleExceptionsKey)
	if err != nil {
		return "", fmt.Errorf("rule exceptions: %w", err)
	}
	grants, dropped, err := readExceptionGrants(rawGrants)
	if err != nil {
		return "", fmt.Errorf("rule exceptions: %w", err)
	}
	if dropped > 0 {
		e.options.Log.Warn("rule exceptions: stored entries that are no grant of a rule exception are not in force", "entries", dropped)
	}
	before, took, hadV2 := len(grants), false, false
	if !nums.TookV2 {
		rawV2, err := get(RuleExceptionsV2Key)
		if err != nil {
			return "", fmt.Errorf("rule exceptions: %w", err)
		}
		var skipped int
		if grants, nums, skipped, err = takeExceptionsV2(rawV2, grants, nums); err != nil {
			return "", fmt.Errorf("rule exceptions of %s: %w", RuleExceptionsV2Key, err)
		}
		took, hadV2 = true, len(bytes.TrimSpace(rawV2)) > 0
		if len(rawV2) > 0 {
			e.options.Log.Info("rule exceptions: took over the exceptions of the earlier format; they are addressed by their key now", "rules", len(grants)-before, "skipped", skipped)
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
			err = e.options.Database.Put(ctx, RuleExceptionsKey, raw)
		}
		if err != nil {
			return "", fmt.Errorf("rule exceptions: %w", err)
		}
	}
	// The grants are stored first: a start that ends between the two writes
	// takes the exceptions of v2 over again, into grants that hold them.
	if !next.same(nums) || took {
		if err := e.putNumbers(ctx, next); err != nil {
			return "", fmt.Errorf("rule exceptions: %w", err)
		}
	}
	e.grants, e.exceptions, e.numbers = grants, view, next
	return renderRuleExceptions(view)
}

func (e *RuleExceptions) AllExceptions() []contractapi.RuleException {
	e.lock.Lock()
	defer e.lock.Unlock()
	return append([]contractapi.RuleException{}, e.exceptions...)
}

// exceptionOf returns the exception of a key among xs.
func exceptionOf(xs []contractapi.RuleException, key string) (contractapi.RuleException, bool) {
	i := slices.IndexFunc(xs, func(x contractapi.RuleException) bool { return x.Key == key })
	if i < 0 {
		return contractapi.RuleException{}, false
	}
	return xs[i], true
}

// applyRuleExceptions swaps the WAF, then stores. It runs under lock. A
// build that fails leaves the running rules, a store that fails takes the swap back.
func (e *RuleExceptions) applyRuleExceptions(ctx context.Context, next []contractapi.ExceptionGrant, entries func(o audit_log.Origin) []audit_log.AuditEntry) error {
	view, nums, err := e.numbers.numbered(next)
	var text string
	if err == nil {
		text, err = renderRuleExceptions(view)
	}
	if err != nil {
		return &ruleset.ErrExceptionRefused{Code: contractapi.CodeExceptionRefused, Status: http.StatusConflict, Detail: err.Error()}
	}
	if err := e.options.Rules.SetExceptions(text); err != nil {
		e.options.Log.Error("rule exception refused, the running rules stay", "err", err)
		return &ruleset.ErrExceptionRefused{Code: contractapi.CodeExceptionRefused, Status: http.StatusConflict, Detail: "The rules did not build, the running rules stay. An id in rules.d may overlap 1900000 to 1999999."}
	}
	if next == nil {
		next = []contractapi.ExceptionGrant{}
	}
	raw, err := json.Marshal(next)
	wrote := false
	if err == nil && !nums.same(e.numbers) {
		wrote = true
		// The numbers first: a number the grants do not use is given up at
		// the next change, a grant without a number would get another one
		// at the next start.
		err = e.putNumbers(ctx, nums)
	}
	if err == nil {
		err = e.options.Audit.Change(ctx, entries, func(ctx context.Context) error { return e.options.Database.Put(ctx, RuleExceptionsKey, raw) })
	}
	if err != nil {
		e.keepNumbers(ctx, wrote)
		if old, rerr := renderRuleExceptions(e.exceptions); rerr == nil {
			_ = e.options.Rules.SetExceptions(old)
		}
		return err
	}
	e.grants, e.exceptions, e.numbers = next, view, nums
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
func exceptionEntry(action string, key, website, reason string, before, after contractapi.RuleException, was, is bool) func(o audit_log.Origin) []audit_log.AuditEntry {
	var b, af any
	if was {
		b = exceptionState(before)
	}
	if is {
		af = exceptionState(after)
	}
	return func(o audit_log.Origin) []audit_log.AuditEntry {
		if o.Reason == "" {
			o.Reason = reason
		}
		return audit_log.One(action, key, website, b, af)(o)
	}
}

// SetException sets an exception for an agent with its token, for the dashboard, or for a
// portal (ADR-0009) with its key. A portal sets at most
// integration.MaxExceptionsPerWebsite per website.
//
// The request names a value (website, path, target, repository) and rules.
// A value that has an exception gets the rules it does not hold yet, each
// with the reason and author of this request; a request that names nothing
// new is answered with the exception as it stands and sets nothing. So the
// same request sent twice, to one gateway or to two, ends as one exception.
func (e *RuleExceptions) SetException(ctx context.Context, req contractapi.ExceptionRequest, by ruleset.Actor) (contractapi.RuleException, error) {
	w, ok := e.options.Websites().Website(req.Website)
	if !ok {
		return contractapi.RuleException{}, &ruleset.ErrExceptionRefused{Code: "not_found", Status: http.StatusNotFound, Detail: "No website with this id, see schild_websites."}
	}
	if len(w.Hosts) == 0 {
		return contractapi.RuleException{}, &ruleset.ErrExceptionRefused{Code: contractapi.CodeWebsiteNoHosts, Status: http.StatusConflict, Detail: "This website has no hosts, an exception would hold for every website of the gateway."}
	}
	repository, _ := rules.ParseRepository(req.Repository) // none has no rules
	for _, id := range req.Rules {
		if !e.options.Rules.HasRule(repository, id) {
			return contractapi.RuleException{}, ruleset.UnknownRule(id, req.Repository)
		}
	}
	key := contractapi.ExceptionKey(w.ID, req.Path, req.Target, req.Repository)
	e.lock.Lock()
	defer e.lock.Unlock()
	now := time.Now().UTC()
	held, stands := exceptionOf(e.exceptions, key)
	var add []string
	for _, r := range slices.Sorted(slices.Values(req.Rules)) {
		if !slices.Contains(held.Rules, r) && !slices.Contains(add, r) {
			add = append(add, r)
		}
	}
	if len(add) == 0 {
		return e.exceptionFor(by, held), nil
	}
	if by.Kind == author.Integration {
		// The exceptions of the website this API set a rule of.
		own := map[string]bool{}
		for _, g := range e.grants {
			if g.Website == w.ID && g.SetBy == by.Kind {
				own[g.Key] = true
			}
		}
		if !own[key] && len(own) >= integration.MaxExceptionsPerWebsite {
			return contractapi.RuleException{}, &ruleset.ErrExceptionRefused{Code: integration.CodeExceptionCap, Status: http.StatusConflict,
				Detail: fmt.Sprintf("This website holds %d exceptions set through this API. Remove one first.", integration.MaxExceptionsPerWebsite)}
		}
	}
	if !stands && len(e.exceptions) >= contractapi.MaxExceptions {
		return contractapi.RuleException{}, &ruleset.ErrExceptionRefused{Code: contractapi.CodeExceptionCap, Status: http.StatusConflict, Detail: fmt.Sprintf("This gateway keeps at most %d exceptions.", contractapi.MaxExceptions)}
	}
	if len(e.grants)+len(add) > contractapi.MaxExceptionGrants {
		return contractapi.RuleException{}, &ruleset.ErrExceptionRefused{Code: contractapi.CodeExceptionCap, Status: http.StatusConflict,
			Detail: fmt.Sprintf("The exceptions of this gateway hold %d rules, and all of them together hold at most %d.", len(e.grants), contractapi.MaxExceptionGrants)}
	}
	next := slices.Clone(e.grants)
	for _, r := range add {
		next = append(next, contractapi.ExceptionGrant{Key: key, Rule: r, Website: w.ID, Hosts: w.Hosts, Path: req.Path, Target: req.Target, Repository: req.Repository,
			Reason: req.Reason, SetBy: by.Kind, TokenID: by.TokenID, TokenLabel: by.Label, Created: now.Format(time.RFC3339)})
	}
	after, _ := exceptionOf(contractapi.ExceptionsOf(next), key)
	if err := e.applyRuleExceptions(ctx, next, exceptionEntry("rule_exception.set", key, w.ID, req.Reason, held, after, stands, true)); err != nil {
		return contractapi.RuleException{}, err
	}
	x, _ := exceptionOf(e.exceptions, key)
	set := x
	set.Rules = add
	e.emitRuleException(events.RuleExceptionSet, now, set, req.Reason, by, "rule exception set")
	return e.exceptionFor(by, x), nil
}

// RemoveException removes an exception, or with rules (ADR-0006) takes only
// those out: the exception stands with the others, under its key. Taking
// out every rule removes it. False for an unknown key or a rule the
// exception does not hold.
func (e *RuleExceptions) RemoveException(ctx context.Context, key string, rules []string, reason string, by ruleset.Actor) (bool, error) {
	e.lock.Lock()
	defer e.lock.Unlock()
	x, ok := exceptionOf(e.exceptions, key)
	if !ok {
		return false, nil
	}
	for _, r := range rules {
		if !slices.Contains(x.Rules, r) {
			return false, nil
		}
	}
	return e.removeGrantsLocked(ctx, x, func(g contractapi.ExceptionGrant) bool { return len(rules) == 0 || slices.Contains(rules, g.Rule) },
		reason, by)
}

// removeGrantsLocked takes the grants of an exception that pick names out.
// False when it names none.
func (e *RuleExceptions) removeGrantsLocked(ctx context.Context, x contractapi.RuleException, pick func(g contractapi.ExceptionGrant) bool, reason string, by ruleset.Actor) (bool, error) {
	var next []contractapi.ExceptionGrant
	gone := x
	gone.Rules = nil
	for _, g := range e.grants {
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
	if err := e.applyRuleExceptions(ctx, next, exceptionEntry("rule_exception.remove", x.Key, x.Website, reason, x, after, true, stands)); err != nil {
		return false, err
	}
	// An exception holds more rules than one request and one event name:
	// the removal is one event per MaxExceptionRules rules.
	now := time.Now().UTC()
	for part := range slices.Chunk(gone.Rules, contractapi.MaxExceptionRules) {
		gone.Rules = part
		e.emitRuleException(events.RuleExceptionRemoved, now, gone, reason, by, "rule exception removed")
	}
	return true, nil
}

func (e *RuleExceptions) emitRuleException(typ string, t time.Time, x contractapi.RuleException, reason string, by ruleset.Actor, summary string) {
	e.options.Events.EmitWithID(msg.NewID(), typ, t, events.RuleExceptionChange{ID: x.RuleNumber, Key: x.Key, Website: x.Website, Path: x.Path, Target: x.Target, Repository: x.Repository, Rules: x.Rules,
		Actor: by.Kind, TokenID: by.TokenID, TokenLabel: by.Label, Reason: reason}, event_log.Index{Summary: summary})
}

var _ ruleset.RuleExceptions = (*RuleExceptions)(nil)
