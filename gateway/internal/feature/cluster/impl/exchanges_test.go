package impl

import (
	"context"
	"strings"
	"testing"

	group "github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
)

type moduleWithExchanges []group.GroupExchange

func (m moduleWithExchanges) GroupExchanges() []group.GroupExchange { return m }

// TestExchangesOfRefusesTheSameKind: of two modules with one kind only one would get the
// messages, and which one is the order of the modules.
func TestExchangesOfRefusesTheSameKind(t *testing.T) {
	t.Parallel()
	answers := func(kind string) map[string]func(context.Context, string, []byte) ([]byte, error) {
		return map[string]func(context.Context, string, []byte) ([]byte, error){kind: nil}
	}
	hears := func(kind string) map[string]func(context.Context, group.OtherGateways, string, []byte) {
		return map[string]func(context.Context, group.OtherGateways, string, []byte){kind: nil}
	}
	for _, c := range []struct {
		name   string
		a, b   group.GroupExchange
		refuse string
	}{
		{"nothing in common", group.GroupExchange{Name: "a", Answers: answers("x")}, group.GroupExchange{Name: "b", Answers: answers("y")}, ""},
		{"a question and a message with one kind", group.GroupExchange{Name: "a", Answers: answers("x")}, group.GroupExchange{Name: "b", Hears: hears("x")}, ""},
		{"one name", group.GroupExchange{Name: "a"}, group.GroupExchange{Name: "a"}, "exchange a"},
		{"one question", group.GroupExchange{Name: "a", Answers: answers("x")}, group.GroupExchange{Name: "b", Answers: answers("x")}, "question x"},
		{"one message", group.GroupExchange{Name: "a", Hears: hears("x")}, group.GroupExchange{Name: "b", Hears: hears("x")}, "message x"},
	} {
		got, err := exchangesOf([]group.ProvidesGroupExchanges{moduleWithExchanges{c.a}, moduleWithExchanges{c.b}})
		if c.refuse == "" && (err != nil || len(got) != 2) {
			t.Errorf("%s: %d exchanges, %v", c.name, len(got), err)
		}
		if c.refuse != "" && (err == nil || !strings.Contains(err.Error(), c.refuse)) {
			t.Errorf("%s: %v, want a refusal that names %q", c.name, err, c.refuse)
		}
	}
}

// TestRoundIsOfTheConfigInForce: the loops go on through a reload, and work with the
// exchange of the new config then. A config without it has no round.
func TestRoundIsOfTheConfigInForce(t *testing.T) {
	t.Parallel()
	var ran []string
	config := func(name string) *connectedModules {
		return &connectedModules{exchanges: []group.GroupExchange{{Name: "a", Round: func(context.Context, group.OtherGateways) { ran = append(ran, name) }}}}
	}
	s := &ClusterState{}
	for _, connected := range []*connectedModules{config("old"), config("new"), {}} {
		s.connected.Store(connected)
		s.exchangeRound(t.Context(), "a")
	}
	if got := strings.Join(ran, " "); got != "old new" {
		t.Errorf("rounds of %q", got)
	}
}
