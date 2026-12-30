//go:build !release

package test

import (
	"context"
	"strings"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/apptest"
	"github.com/deutschland-schild/schild/gateway/internal/apptest/group_of_gateways"
)

// A key is replaced by another key that reads as the same JSON (digits and
// blanks), and a value of another owner in one piece by one that differs in
// its blanks only. Both changes reach the other gateway: the gateway does
// not read these values, so only their bytes say whether they changed.
func TestGroupSharesAChangeOfAnOpaqueValueThatReadsAsTheSameJSON(t *testing.T) {
	apptest.Parallel(t)
	a, b := group_of_gateways.Pair(t)
	group_of_gateways.InService(t, a, b)
	ctx := context.Background()
	nodes := []*group_of_gateways.GroupNode{a, b}
	for _, c := range []struct{ key, first, second string }{
		{"agent_pseudonym_key_v1", strings.Repeat(" ", 31) + "1", "1" + strings.Repeat(" ", 31)},
		{"opaque_text_v1", ` "text"`, `"text" `},
	} {
		if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, c.key, []byte(c.first)); err != nil {
			t.Fatal(err)
		}
		onBoth(t, nodes, c.key, "the first value of "+c.key+" is not on both gateways", func(g *group_of_gateways.GroupNode) bool { return kvOf(g, c.key) == c.first })
		if err := apptest.DatabaseOf(a.H.Gateway).Put(ctx, c.key, []byte(c.second)); err != nil {
			t.Fatal(err)
		}
		onBoth(t, nodes, c.key, "the second value of "+c.key+" is not on both gateways", func(g *group_of_gateways.GroupNode) bool { return kvOf(g, c.key) == c.second })
	}
}
