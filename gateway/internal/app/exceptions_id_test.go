package app

import (
	"testing"

	contractapi "github.com/deutschland-schild/schild/contract/agentapi"
)

// draws makes freeExceptionID draw the given numbers, then the last one
// again and again. It returns how often it drew.
func draws(t *testing.T, seq ...int) *int {
	t.Helper()
	old := pickExceptionID
	t.Cleanup(func() { pickExceptionID = old })
	n := 0
	pickExceptionID = func(span int) int {
		if span != contractapi.ExceptionIDMax-contractapi.ExceptionIDMin+1 {
			t.Errorf("drew from %d ids, the range holds %d", span, contractapi.ExceptionIDMax-contractapi.ExceptionIDMin+1)
		}
		i := min(n, len(seq)-1)
		n++
		return seq[i]
	}
	return &n
}

func exceptionsWith(ids ...int) []contractapi.RuleException {
	xs := make([]contractapi.RuleException, len(ids))
	for i, id := range ids {
		xs[i].ID = id
	}
	return xs
}

// The id of a new exception is drawn from the whole range, both ends
// included.
func TestFreeExceptionIDIsTheDrawnOne(t *testing.T) {
	const span = contractapi.ExceptionIDMax - contractapi.ExceptionIDMin + 1
	for _, d := range []int{0, 4711, span - 1} {
		n := draws(t, d)
		if got := freeExceptionID(exceptionsWith(contractapi.ExceptionIDMin + 1)); got != contractapi.ExceptionIDMin+d || *n != 1 {
			t.Fatalf("draw %d: id %d after %d draws", d, got, *n)
		}
	}
}

// A drawn id that is taken is drawn again.
func TestFreeExceptionIDDrawsAgainWhenTaken(t *testing.T) {
	n := draws(t, 7, 8, 7, 9)
	held := exceptionsWith(contractapi.ExceptionIDMin+7, contractapi.ExceptionIDMin+8)
	if got := freeExceptionID(held); got != contractapi.ExceptionIDMin+9 || *n != 4 {
		t.Fatalf("id %d after %d draws", got, *n)
	}
}

// Every draw is taken (a range that is nearly full, or a broken source):
// the lowest free id, after a bounded number of draws.
func TestFreeExceptionIDFallsBackToTheLowestFree(t *testing.T) {
	n := draws(t, 1)
	held := exceptionsWith(contractapi.ExceptionIDMin, contractapi.ExceptionIDMin+1, contractapi.ExceptionIDMin+3)
	if got := freeExceptionID(held); got != contractapi.ExceptionIDMin+2 {
		t.Fatalf("id %d, want the lowest free id %d", got, contractapi.ExceptionIDMin+2)
	}
	if *n != exceptionIDTries {
		t.Fatalf("%d draws, want %d", *n, exceptionIDTries)
	}

	// All ids but one are taken: that one, whatever is drawn.
	var full []contractapi.RuleException
	const free = contractapi.ExceptionIDMax - 5
	for id := contractapi.ExceptionIDMin; id <= contractapi.ExceptionIDMax; id++ {
		if id != free {
			full = append(full, contractapi.RuleException{ID: id})
		}
	}
	draws(t, 0)
	if got := freeExceptionID(full); got != free {
		t.Fatalf("id %d, want the only free id %d", got, free)
	}
}

// The source of the gateway: ids in the range, never a taken one, and not
// one after the other.
func TestFreeExceptionIDFromTheRealSource(t *testing.T) {
	var held []contractapi.RuleException
	seen := map[int]bool{}
	ascending := true
	for i := range contractapi.MaxExceptions {
		id := freeExceptionID(held)
		if id < contractapi.ExceptionIDMin || id > contractapi.ExceptionIDMax {
			t.Fatalf("id %d is outside the range", id)
		}
		if seen[id] {
			t.Fatalf("id %d was taken", id)
		}
		if i > 0 && id != held[i-1].ID+1 {
			ascending = false
		}
		seen[id] = true
		held = append(held, contractapi.RuleException{ID: id})
	}
	if ascending {
		t.Fatal("the ids came one after the other, not at random")
	}
}
