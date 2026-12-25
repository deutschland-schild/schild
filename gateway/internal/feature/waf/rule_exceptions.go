package waf

import (
	"encoding/json"
	"errors"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// The rule exceptions as a group shares them (cluster.SharedValue), also in a build without
// this module: its state would differ from that of its group otherwise.
const (
	// RuleExceptionsKey is the row of schild.db with the grants.
	RuleExceptionsKey = "rule_exceptions_v3"
	// RuleExceptionsV2Key is the row of 0.1.0-alpha.15 and before. Gateways of the older
	// build still share it with each other. This one neither hands it over nor takes it.
	RuleExceptionsV2Key = "rule_exceptions_v2"
)

// NameExceptionGrant names a rule exception by its key and its rule
// (contractapi.GrantEntryKey), so the rules of one exception are entries of their
// own: two gateways that set different rules for one value both keep theirs, and a
// removal removes the rules it names and no other. Only a grant is taken from
// another gateway.
func NameExceptionGrant(item []byte) (name string, valid bool, err error) {
	var g struct {
		Key  *string `json:"exception"`
		Rule *string `json:"rule"`
	}
	if json.Unmarshal(item, &g) != nil || g.Key == nil || g.Rule == nil {
		return "", false, errors.New("item of the rule exceptions has no exception and rule")
	}
	var whole contractapi.ExceptionGrant
	valid = json.Unmarshal(item, &whole) == nil && contractapi.ValidGrant(whole)
	return contractapi.GrantEntryKey(*g.Key, *g.Rule), valid, nil
}
