package table_definitions

import (
	"slices"
	"testing"
)

func TestRegister(t *testing.T) {
	old := registered
	t.Cleanup(func() { registered = old })
	Register(TablesOfFeature{Name: "notes", Baseline: "CREATE TABLE notes (id INTEGER)"})
	Register(TablesOfFeature{Name: "links", Baseline: "CREATE TABLE links (id INTEGER)"})
	var names []string
	for _, tables := range Registered() {
		names = append(names, tables.Name)
	}
	if !slices.Equal(names, []string{"links", "notes"}) {
		t.Fatalf("registered: %v", names)
	}
	for what, tables := range map[string]TablesOfFeature{
		"twice":                   {Name: "notes", Baseline: "CREATE TABLE other (id INTEGER)"},
		"no name":                 {Baseline: "CREATE TABLE other (id INTEGER)"},
		"no baseline":             {Name: "other"},
		"a migration without SQL": {Name: "other", Baseline: "CREATE TABLE other (id INTEGER)", Migrations: []Migration{{Name: "x"}}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", what)
				}
			}()
			Register(tables)
		}()
	}
}
