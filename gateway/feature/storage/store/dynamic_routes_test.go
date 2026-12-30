package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestDynamicRoutesAreReplacedAsAWhole(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "schild.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	stored := func(want string) {
		t.Helper()
		all, err := s.DynamicRoutes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, r := range all {
			got += r.ID + string(r.Route)
			if r.HandOver {
				got += "!"
			}
		}
		if got != want {
			t.Fatalf("stored are %s, want %s", got, want)
		}
	}
	stored("")
	if err := s.ReplaceDynamicRoutes(ctx, []DynamicRoute{{ID: "z", Route: []byte("{1}")}, {ID: "a", Route: []byte("{2}"), HandOver: true}}); err != nil {
		t.Fatal(err)
	}
	stored("z{1}a{2}!")

	// A look whether a change can be stored changes nothing.
	if err := s.CanReplaceDynamicRoutes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	stored("z{1}a{2}!")

	// A change that fails in the middle leaves what was stored.
	twice := []DynamicRoute{{ID: "b", Route: []byte("{3}")}, {ID: "b", Route: []byte("{4}")}}
	if s.CanReplaceDynamicRoutes(ctx, twice) == nil || s.ReplaceDynamicRoutes(ctx, twice) == nil {
		t.Fatal("two routes with one id are stored")
	}
	stored("z{1}a{2}!")

	// Whoever writes next on the connection does not wait for the disk as a route does.
	var synchronous int
	if err := s.DB().QueryRow("PRAGMA synchronous").Scan(&synchronous); err != nil || synchronous != 1 {
		t.Fatalf("synchronous is %d, %v, want NORMAL", synchronous, err)
	}
}
