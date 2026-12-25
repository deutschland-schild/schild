package rule_exceptions

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
	"github.com/deutschland-schild/schild/contract/author"
)

// exceptionV2 is one exception as rule_exceptions_v2 holds it.
type exceptionV2 struct {
	ID         int         `json:"id"`
	Website    string      `json:"website"`
	Hosts      []string    `json:"hosts"`
	Path       string      `json:"path"`
	Target     string      `json:"target"`
	Repository string      `json:"repository"`
	Rules      []string    `json:"rules"`
	Reason     string      `json:"reason"`
	SetBy      author.Kind `json:"set_by"`
	TokenID    string      `json:"token_id"`
	TokenLabel string      `json:"token_label"`
	Created    string      `json:"created"`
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
		if x.SetBy.IsZero() {
			x.SetBy = author.Agent // stored before ADR-0006: only agents set exceptions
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
