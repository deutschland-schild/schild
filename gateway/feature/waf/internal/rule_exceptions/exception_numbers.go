package rule_exceptions

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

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

func (e *RuleExceptions) putNumbers(ctx context.Context, n exceptionNumbers) error {
	if n.Numbers == nil {
		n.Numbers = map[string]int{}
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return e.options.Database.Put(ctx, exceptionNumbersKey, raw)
}

// keepNumbers stores the numbers in force again after a change of
// the grants was refused: the numbers go to the store before the grants, and
// an exception that stands keeps its number over a restart (ADR-0006). It runs
// under lock.
func (e *RuleExceptions) keepNumbers(ctx context.Context, wrote bool) {
	if !wrote {
		return
	}
	if err := e.putNumbers(ctx, e.numbers); err != nil {
		e.options.Log.Error("rule exceptions: the numbers of a refused change stay stored; an exception may have another number after a restart", "err", err)
	}
}
