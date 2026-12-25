package gateway_test

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	overviewFile    = "ARCHITECTURE.md"
	overviewHeading = "What a module can do beyond `Build`"
)

// overviewRow is one interface in the overview: | `package.Name` | factory or service | text | `feature` |
var overviewRow = regexp.MustCompile("^\\| `([^`]+)` \\| (factory|service) \\| (.+) \\| `([a-z_]+)` \\|$")

// TestOverviewOfModuleInterfaces: the overview in ARCHITECTURE.md names every interface that a guard
// of a service or a factory names, with the one of the two that has it and a feature that does. The
// website reads the same tables (site/modules/module-interfaces/parse.ts).
func TestOverviewOfModuleInterfaces(t *testing.T) {
	folders, err := filepath.Glob("internal/feature/*")
	if err != nil || len(folders) == 0 {
		t.Fatalf("internal/feature: %v, %d folders", err, len(folders))
	}
	source := parseGateway(t)
	features := map[string][]string{} // that have it, by the interface and who carries it
	for _, folder := range folders {
		for _, guard := range source.guardsOfModule(filepath.ToSlash(folder)) {
			if guard.name == "SchildServiceFactory" || guard.name == "SchildService" { // every module
				continue
			}
			has := guard.inOverview()
			features[has] = append(features[has], filepath.Base(folder))
		}
	}
	shown := map[string]bool{}
	for _, line := range strings.Split(overviewOfModuleInterfaces(t), "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		row := overviewRow.FindStringSubmatch(line)
		if row == nil {
			t.Errorf("%s: this row is not | `package.Name` | factory or service | text | `feature` |, and the website cannot read it: %s", overviewFile, line)
			continue
		}
		has, example := row[1]+" on the "+row[2], row[4]
		switch {
		case shown[has]:
			t.Errorf("%s names %s twice", overviewFile, has)
		case len(features[has]) == 0:
			t.Errorf("%s names %s, and no guard does", overviewFile, has)
		case !slices.Contains(features[has], example):
			t.Errorf("%s: %s is not in %s, but in %s", overviewFile, has, example, strings.Join(features[has], ", "))
		}
		shown[has] = true
	}
	for _, has := range slices.Sorted(maps.Keys(features)) {
		if !shown[has] {
			t.Errorf("%s lacks %s, which %s has: add a row to %q", overviewFile, has, strings.Join(features[has], ", "), overviewHeading)
		}
	}
}

// inOverview is the interface as the overview names it, and who carries it. CalledFromHotPath has
// one row for all features.
func (g moduleGuard) inOverview() string {
	name := g.String()
	if g.name == "CalledFromHotPath" {
		name = g.name
	}
	if g.onFactory {
		return name + " on the factory"
	}
	return name + " on the service"
}

// overviewOfModuleInterfaces is the section with the overview, without the rest of the file.
func overviewOfModuleInterfaces(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile(overviewFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, section := range strings.Split(string(text), "\n## ")[1:] {
		if heading, _, _ := strings.Cut(section, "\n"); strings.HasSuffix(heading, overviewHeading) {
			return section
		}
	}
	t.Fatalf("%s has no section %q", overviewFile, overviewHeading)
	return ""
}
