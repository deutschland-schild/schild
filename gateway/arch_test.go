package gateway_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	modulePrefix   = "github.com/deutschland-schild/schild/gateway/"
	internalPrefix = modulePrefix + "internal/"
)

// The packages the rules below are about. Each is named in full, so that
// TestNamedPackagesExist notices when one moves: a rule about a folder that is
// gone passes and checks nothing.
var (
	contractsPackage    = "internal/core/modules"
	requestPathPackage  = "internal/feature/hot_path/impl/request_path"
	corePackage         = "internal/core"
	storePackage        = "internal/feature/storage/store"
	storedEventsPackage = "internal/feature/events/stored_events"
	auditLogPackage     = "internal/feature/audit_log"

	// featurePackages import of each other the contract only.
	featurePackages = []string{
		"internal/feature/accesslock",
		"internal/feature/allowlist",
		"internal/feature/audit_log",
		"internal/feature/behaviour",
		"internal/feature/blocked_addresses",
		"internal/feature/bots",
		"internal/feature/cluster",
		"internal/feature/crawlers",
		"internal/feature/dynamic_routes",
		"internal/feature/events",
		"internal/feature/export",
		"internal/feature/geo",
		"internal/feature/hot_path",
		"internal/feature/humancheck",
		"internal/feature/jobs",
		"internal/feature/metrics",
		"internal/feature/preflight",
		"internal/feature/released_clients",
		"internal/feature/servercheck",
		"internal/feature/setup_wizard",
		"internal/feature/status_command",
		"internal/feature/storage",
	}
	// hotPathPackages must reach neither the store nor the management APIs, and what lies
	// below them neither.
	hotPathPackages = []string{
		"internal/feature/behaviour",
		"internal/feature/behaviour/impl/behaviour_engine",
		"internal/lib/blockpage",
		"internal/core/caddy_config",
		"internal/core/caddymodule",
		"internal/lib/clientip",
		"internal/lib/decide",
		"internal/host/failopen",
		"internal/feature/geo",
		"internal/feature/hot_path",
		"internal/feature/metrics",
		"internal/feature/monitoring",
		"internal/lib/pagekit",
		"internal/feature/waf",
	}
	// notHotPath lie below one of the hotPathPackages and are not on the hot
	// path: the rule repositories load and store their rules in the background,
	// their exchange with the group runs there too, and the blocks of clients and
	// the exceptions from rules are stored there.
	notHotPath = []string{
		"internal/feature/behaviour/impl",
		"internal/feature/behaviour/impl/stored_blocks",
		"internal/feature/waf/impl",
		"internal/feature/waf/impl/registry",
		"internal/feature/waf/impl/rule_exceptions",
		"internal/feature/waf/ruleset",
	}
	// managementPackages import of featurePackages the contract only.
	managementPackages = []string{
		"internal/feature/agentapi",
		"internal/feature/dashboard",
		"internal/feature/integrationapi",
	}
	// contractPackages are what a feature lets the others know of it. The feature
	// itself lies in impl below them. What only features need of each other lies
	// here, not in contractsPackage (TestCoreHoldsOnlyItsOwnContracts).
	contractPackages = []string{
		"internal/feature/accesslock",
		"internal/feature/agentapi",
		"internal/feature/allowlist",
		"internal/feature/audit_log",
		"internal/feature/audit_log/outbox",
		"internal/feature/behaviour",
		"internal/feature/blocked_addresses",
		"internal/feature/bots",
		"internal/feature/cluster",
		"internal/feature/crawlers",
		"internal/feature/dashboard",
		"internal/feature/dynamic_routes",
		"internal/feature/events",
		"internal/feature/events/stored_events",
		"internal/feature/geo",
		"internal/feature/hot_path",
		"internal/feature/hot_path/hard_limits",
		"internal/feature/humancheck",
		"internal/feature/integrationapi",
		"internal/feature/integrationapi/portal_api_keys",
		"internal/feature/jobs",
		"internal/feature/metrics",
		"internal/feature/monitoring",
		"internal/feature/monitoring/reqring",
		"internal/feature/preflight",
		"internal/feature/released_clients",
		"internal/feature/servercheck",
		"internal/feature/storage",
		"internal/feature/storage/retention",
		"internal/feature/storage/store",
		"internal/feature/storage/table_definitions",
		"internal/feature/waf",
		"internal/feature/waf/ruleset",
	}
	// modulePackages are the features that are modules: a build can leave
	// them out (RFC-0153, phase 4). TestModuleImports holds their rules.
	modulePackages = []string{
		"internal/feature/accesslock",
		"internal/feature/agentapi",
		"internal/feature/allowlist",
		"internal/feature/audit_log",
		"internal/feature/behaviour",
		"internal/feature/blocked_addresses",
		"internal/feature/bots",
		"internal/feature/cluster",
		"internal/feature/crawlers",
		"internal/feature/dashboard",
		"internal/feature/dynamic_routes",
		"internal/feature/events",
		"internal/feature/export",
		"internal/feature/geo",
		"internal/feature/hot_path",
		"internal/feature/humancheck",
		"internal/feature/integrationapi",
		"internal/feature/jobs",
		"internal/feature/metrics",
		"internal/feature/monitoring",
		"internal/feature/preflight",
		"internal/feature/released_clients",
		"internal/feature/servercheck",
		"internal/feature/setup_wizard",
		"internal/feature/status_command",
		"internal/feature/storage",
		"internal/feature/waf",
	}
	// notYetModules lie in internal/feature and keep no import rule yet.
	// TEMPORARY: a package leaves the list when it becomes a module
	// (RFC-0153, phase 4).
	notYetModules = []string{
		"internal/feature/waf_crowdsec",
	}
)

// oneOf returns the package of list that pkg is or lies in.
func oneOf(list []string, pkg string) (string, bool) {
	for _, p := range list {
		if pkg == p || strings.HasPrefix(pkg, p+"/") {
			return p, true
		}
	}
	return "", false
}

// featureOf returns the folder of internal/feature that pkg is or lies in, ""
// for none.
func featureOf(pkg string) string {
	rest, ok := strings.CutPrefix(pkg, "internal/feature/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// TestNamedPackagesExist: every package a check names is there. The checks are
// the rules in this file, the strict budget in quality_test.go and the list of
// what schild-agent must not link.
func TestNamedPackagesExist(t *testing.T) {
	named := slices.Concat([]string{contractsPackage, requestPathPackage, corePackage, storePackage, auditLogPackage}, featurePackages, hotPathPackages, notHotPath, managementPackages, contractPackages, modulePackages, notYetModules, exportsMoreThanNeeded)
	agent, err := parser.ParseFile(token.NewFileSet(), "cmd/schild-agent/main_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fromAgent := 0
	ast.Inspect(agent, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(s, internalPrefix) {
				named, fromAgent = append(named, strings.TrimPrefix(s, modulePrefix)), fromAgent+1
			}
		}
		return true
	})
	if fromAgent == 0 {
		t.Error("cmd/schild-agent/main_test.go names no package of the gateway")
	}
	for _, pkg := range named {
		if files, _ := filepath.Glob(filepath.Join(pkg, "*.go")); len(files) == 0 {
			t.Errorf("a check names %s, and there is no such package", pkg)
		}
	}
	// The other way round: no folder of internal/feature is without a rule by
	// accident.
	folders, err := filepath.Glob("internal/feature/*")
	if err != nil || len(folders) == 0 {
		t.Fatalf("internal/feature: %v, %d folders", err, len(folders))
	}
	for _, dir := range folders {
		if !slices.Contains(slices.Concat(featurePackages, managementPackages, hotPathPackages, notYetModules), filepath.ToSlash(dir)) {
			t.Errorf("%s is in none of the lists of this file", dir)
		}
	}
}

func walkNonTestGoFiles(t *testing.T, root string, fn func(path, pkgRel string, file *ast.File)) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		pkgRel := filepath.ToSlash(filepath.Dir(path))
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}
		fn(path, pkgRel, file)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

// definesTables reports whether an import is one of table definitions. A feature defines its
// tables in impl/<name>_tables, and the store makes the tables of all features, also of those
// that a build leaves out: schild.db has one version. The package holds data and imports no
// store, which impl does: so the store can read it.
func definesTables(importer, target string) bool {
	feature := featureOf(target)
	tables := target == "internal/feature/"+feature+"/impl/"+feature+"_tables" || filepath.Base(target) == "for_storage"
	return tables && (importer == storePackage || featureOf(importer) == feature)
}

// legacyManagementFeatureImports freezes pre-existing files during the
// incremental migration to feature-owned Routes() mounts. The migration is
// complete: a management API reaches features only through
// their contracts, and consumer-side interfaces wired in internal/core. Keep this map
// empty; never add a new entry.
var legacyManagementFeatureImports = map[string]bool{}

// TestArchitectureImportBoundaries enforces the package dependency boundaries
// documented in gateway/CODING_GUIDELINES.md so import cycles and hot-path
// leaks are caught automatically at test time.
func TestArchitectureImportBoundaries(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !strings.HasPrefix(importPath, internalPrefix) {
				continue
			}
			target := strings.TrimPrefix(importPath, modulePrefix)
			if definesTables(pkgRel, target) {
				continue
			}

			toContract := slices.Contains(contractPackages, target)

			// Rule 2: a feature imports neither the gateway that runs it nor another feature, only its contract.
			own, isFeature := oneOf(featurePackages, pkgRel)
			other, toFeature := oneOf(featurePackages, target)
			if isFeature && (target == corePackage || toFeature && other != own && !toContract) {
				t.Errorf("%s: %s must not import %s", path, own, target)
			}

			// Rule 2a: of an API it imports the contract only.
			_, toAPI := oneOf(managementPackages, target)
			if isFeature && toAPI && !toContract {
				t.Errorf("%s: %s must not import %s, only the contract of an API", path, own, target)
			}

			// Rule 2b: a contract knows no feature, not even its own API, so that
			// a build with a contract has no implementation in it (RFC-0153). The
			// contract of a feature can be more than one package, as waf and
			// waf/ruleset: these may know each other.
			//
			// The audit log is none of the others: an entry is part of the change it is about,
			// so a contract can name it.
			// TEMPORARY: the rows of all tables lie in the storage, and some contracts
			// name them, until each table lies with its owner. A stored event or incident is
			// what an EventLog takes and what the APIs answer with.
			ownContract := toContract && featureOf(target) == featureOf(pkgRel)
			nameable := target == storePackage || target == storedEventsPackage || target == auditLogPackage
			if slices.Contains(contractPackages, pkgRel) && !slices.Contains(notYetModules, pkgRel) && (strings.HasPrefix(target, "internal/feature/") && !ownContract && !nameable || target == corePackage) {
				t.Errorf("%s: the contract %s must not import %s", path, pkgRel, target)
			}

			// Rule 3: the hot path imports neither the SQLite store, nor the stored events, nor a management API.
			// What a feature does with every request has a rule of its own (TestForHotPathImports).
			_, toManagement := oneOf(managementPackages, target)
			_, onHotPath := oneOf(hotPathPackages, pkgRel)
			if onHotPath && !slices.Contains(notHotPath, pkgRel) && (target == storePackage || target == storedEventsPackage || toManagement) {
				t.Errorf("%s: %s is on the hot path and must not import %s", path, pkgRel, target)
			}

			// Rule 4: a management API imports no feature, only its contract.
			// legacyManagementFeatureImports freezes pre-existing files during the
			// incremental migration to feature-owned Routes() mounts.
			if own, ok := oneOf(managementPackages, pkgRel); ok && toFeature && !toContract && !legacyManagementFeatureImports[filepath.ToSlash(path)] {
				t.Errorf("%s: management package %s must not import %s", path, own, target)
			}
		}
	})
}

// moduleImportsForNow are the imports TestModuleImports lets pass, as
// "importer -> imported". TEMPORARY: never add one without a line that says
// when it goes.
var moduleImportsForNow = map[string]string{
	"cmd/schild-agent -> internal/feature/servercheck/host_cli":                             "never: schild-agent is a program of its own that no build of the gateway contains, and its main_test.go says what it may link",
	"cmd/schild -> internal/feature/preflight/caddymodule":                                  "never: `schild preflight` checks for `schild run`, a Caddy with the plugin has neither",
	"cmd/schild -> internal/feature/preflight/impl":                                         "never: `schild run` makes the checks before Caddy starts, and takes the lock after them",
	"cmd/schild -> internal/feature/setup_wizard/caddymodule":                               "never: `schild init` sets up the service of the schild binary, a Caddy with the plugin has none",
	"cmd/schild -> internal/feature/status_command/caddymodule":                             "never: the commands are those of the schild binary, a Caddy with the plugin has none",
	"internal/apptest -> internal/feature/audit_log/impl":                                   "never: tests ask the log what no module asks, no build has it",
	"internal/apptest/test_commands -> internal/feature/audit_log/impl":                     "never: it reads the entries as `schild audit` does, no build has it",
	"internal/apptest -> internal/feature/bots/impl":                                        "never: it is the harness of the tests, no build has it, and it reads the day of the shipped ranges",
	"internal/apptest -> internal/feature/geo/impl":                                         "when the database for tests is a package of its own",
	"internal/apptest -> internal/feature/waf/for_hot_path":                                 "never: tests fill the slots of the inspections, no build has it",
	"internal/apptest/embedded_caddy -> internal/feature/waf/for_hot_path":                  "never: as internal/feature/waf/impl/engine",
	"internal/apptest/embedded_caddy -> internal/feature/waf/impl/engine":                   "never: it runs a real gate behind Caddy for tests, no build has it",
	"internal/apptest -> internal/feature/events/impl":                                      "never: it waits until the events are stored and checks each against its schema, no build has it",
	"internal/apptest -> internal/feature/hot_path/impl":                                    "never: it sends requests through the gate without Caddy, no build has it",
	"internal/apptest -> internal/feature/hot_path/impl/request_path":                       "never: as internal/feature/hot_path/impl",
	"internal/apptest/embedded_caddy -> internal/feature/hot_path/impl":                     "never: it runs a real gate behind Caddy for tests, no build has it",
	"internal/apptest/embedded_caddy -> internal/feature/hot_path/impl/request_path":        "never: as internal/feature/hot_path/impl",
	"internal/apptest/embedded_caddy -> internal/feature/hot_path/impl/admission/connlimit": "never: as internal/feature/hot_path/impl",
	"internal/apptest/loaded_build -> internal/feature/hot_path/impl":                       "never: it looks whom the hot path of a loaded build asks, no build has it",
	"internal/apptest/loaded_build -> internal/feature/hot_path/impl/request_path":          "never: as internal/feature/hot_path/impl",
	"internal/feature/waf/impl/registry -> internal/feature/waf_crowdsec":                   "when the crowdsec rules are a module",
	"internal/feature/waf_crowdsec -> internal/feature/waf/impl/engine":                     "when the crowdsec rules are a module",
}

// TestModuleImports: a module can be left out of a build. Nobody imports it
// but its own packages and the list of a build; its contract is there for all.
// The module imports of other features the contracts only, not the app, and
// speaks to Caddy in its package caddymodule only.
func TestModuleImports(t *testing.T) {
	used := map[string]bool{}
	for _, root := range []string{"internal", "caddyplugin", "cmd"} {
		walkNonTestGoFiles(t, root, func(path, pkgRel string, file *ast.File) {
			if strings.HasPrefix(pkgRel, "internal/tools/") {
				return // programs for the build, no part of the gateway
			}
			own, inModule := oneOf(modulePackages, pkgRel)
			for _, imp := range file.Imports {
				target, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				if inModule && strings.HasPrefix(target, "github.com/caddyserver/") && pkgRel != own+"/caddymodule" {
					t.Errorf("%s: only %s/caddymodule imports Caddy", path, own)
				}
				target, ours := strings.CutPrefix(target, modulePrefix)
				if !ours || definesTables(pkgRel, target) {
					continue
				}
				pair := pkgRel + " -> " + target
				if _, ok := moduleImportsForNow[pair]; ok {
					used[pair] = true
					continue
				}
				if other, ok := oneOf(modulePackages, target); ok && other != own && pkgRel != "caddyplugin/standard" && !slices.Contains(contractPackages, target) {
					t.Errorf("%s: %s is a module, a build can leave it out", path, target)
				}
				if inModule && (target == corePackage || strings.HasPrefix(target, "internal/feature/") && !strings.HasPrefix(target+"/", own+"/") && !slices.Contains(contractPackages, target)) {
					t.Errorf("%s: the module %s must not import %s", path, own, target)
				}
			}
		})
	}
	for pair, until := range moduleImportsForNow {
		if !used[pair] {
			t.Errorf("%s is gone (it was allowed until %q): take it out of moduleImportsForNow", pair, until)
		}
	}
}

// hotPathAsks are the features the hot path asks although they bring no stage, and what for.
// It imports the contract of each and nothing below it.
var hotPathAsks = map[string]string{
	"internal/feature/events":  "draws the number of an incident, which stands on the block page",
	"internal/feature/metrics": "has the counters that the hot path increments",
}

// TestHotPathImportsNoStage: the hot path says itself what a stage is, and imports no feature
// that brings one (RFC-0174, AC-2). So a build can leave each of them out, and nothing of a
// feature runs with a request that its stage does not show.
func TestHotPathImportsNoStage(t *testing.T) {
	source := parseGateway(t)
	// The stages the contract defines, and the features that hand them out. A FinishedStage only
	// listens at the end, so events may bring one and be asked for a number too.
	bringers := map[string][]string{}
	for _, file := range source.code("internal/feature/hot_path", false) {
		for _, spec := range file.types() {
			if name := spec.Name.Name; strings.HasPrefix(name, "Provides") && strings.HasSuffix(name, "Stage") && name != "ProvidesFinishedStage" {
				bringers[name] = nil
			}
		}
	}
	if len(bringers) == 0 {
		t.Fatal("feature/hot_path defines no stage: the test does not see them any more")
	}
	for _, file := range source.files {
		feature := featureOf(file.folder)
		if file.isTest || feature == "" || feature == "hot_path" {
			continue
		}
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				name, _ := strings.CutPrefix(selectorText(selector), "hot_path.")
				if by, ok := bringers[name]; ok && !slices.Contains(by, feature) {
					bringers[name] = append(by, feature)
				}
			}
			return true
		})
	}
	for stage, features := range bringers {
		if len(features) != 1 {
			t.Errorf("hot_path.%s is brought by %q, want one feature", stage, features)
		}
		for _, feature := range features {
			if hotPathAsks["internal/feature/"+feature] != "" {
				t.Errorf("%s brings hot_path.%s: take it out of hotPathAsks, the hot path asks its stage", feature, stage)
			}
		}
	}

	imported := map[string]bool{}
	for _, file := range source.code("internal/feature/hot_path", true) {
		for _, spec := range file.syntax.Imports {
			target := strings.TrimPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix)
			if feature := featureOf(target); feature == "" || feature == "hot_path" {
				continue
			}
			imported[target] = true
			if hotPathAsks[target] == "" {
				t.Errorf("%s: the hot path imports %s; let the feature bring a stage (CODING_GUIDELINES.md, section 8)", file.position(spec), target)
			}
		}
	}
	for target := range hotPathAsks {
		if !imported[target] {
			t.Errorf("the hot path does not import %s any more: take it out of hotPathAsks", target)
		}
	}
}

// TestForHotPathImports: what a feature does with every request lies in its folder
// for_hot_path. It cannot reach the database or a management API: it imports neither the
// storage nor an API, and no impl, also not in a test. What it needs of its feature is the
// interface CalledFromHotPath (RFC-0174, AC-2).
func TestForHotPathImports(t *testing.T) {
	folders := map[string]bool{}
	for _, file := range parseGateway(t).files {
		own := featureOf(file.folder)
		if own == "" || filepath.Base(file.folder) != "for_hot_path" {
			continue
		}
		folders[file.folder] = true
		for _, spec := range file.syntax.Imports {
			target, ours := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix)
			if !ours {
				continue
			}
			parts := strings.Split(target, "/")
			_, toManagement := oneOf(managementPackages, target)
			switch {
			case slices.Contains(parts, "impl"):
				t.Errorf("%s: %s is an impl, ask for it in feature/%s/called_from_hot_path.go", file.position(spec), target, own)
			case featureOf(target) == "storage", target == storedEventsPackage, slices.Contains(parts, "for_storage"):
				t.Errorf("%s: %s reaches the storage, and a request never waits for it (ADR-0002)", file.position(spec), target)
			case toManagement:
				t.Errorf("%s: %s is a management API, and visitors and management stay apart (ADR-0007)", file.position(spec), target)
			}
		}
	}
	if len(folders) == 0 {
		t.Error("no feature has a folder for_hot_path: the test does not see them any more")
	}
}

// TestClusterNamesNoFeature: the group knows the mesh and its members, and nothing of what
// travels between them (RFC-0174, 3.3). What a feature shares it brings itself, in its folder
// for_cluster. So a build can leave the feature out, and a new one needs no change in cluster.
//
// The storage is no such feature: every build has it, it shares nothing itself, and the group
// reads and writes the shared rows in it. Nor is the hot path, whose contract says what the
// stage of the group is, nor the audit log: the group writes entries about its own members.
//
// TEMPORARY: the group hands on the events and the entries of the audit log itself, because its
// heads say how far a member is with them. That leaves when each exchange lies in the folder
// for_cluster of its feature.
func TestClusterNamesNoFeature(t *testing.T) {
	notShared := []string{"", "cluster", "storage", "hot_path", "audit_log", "events"}
	walkNonTestGoFiles(t, "internal/feature/cluster", func(path, _ string, file *ast.File) {
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if feature := featureOf(strings.TrimPrefix(target, modulePrefix)); !slices.Contains(notShared, feature) {
				t.Errorf("%s: imports %s; let %s bring it in feature/%s/for_cluster", path, target, feature, feature)
			}
		}
	})
}

// TestMonitoringNamesNoServerCheck: the monitoring says in its own contract what it wants to
// know of the server (monitoring.ProvidesOperatingSystem), and servercheck answers in
// impl/for_monitoring.go (RFC-0174, 3.11).
func TestMonitoringNamesNoServerCheck(t *testing.T) {
	walkNonTestGoFiles(t, "internal/feature/monitoring", func(path, _ string, file *ast.File) {
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if featureOf(strings.TrimPrefix(target, modulePrefix)) == "servercheck" {
				t.Errorf("%s: imports %s; let servercheck bring it in feature/servercheck/impl/for_monitoring.go", path, target)
			}
		}
	})
}

// TestNoInitInFeaturesOrApp enforces explicit wiring instead of hidden init()
// registration magic in the app, the featurePackages and the contracts between modules.
func TestNoInitInFeaturesOrApp(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		own, isModule := oneOf(modulePackages, pkgRel)
		if _, ok := oneOf(featurePackages, pkgRel); !ok && !isModule && pkgRel != corePackage && pkgRel != contractsPackage || isModule && pkgRel == own+"/caddymodule" {
			return
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "init" {
				t.Errorf("%s: init() is forbidden in %s; wire components explicitly in core.NewGateway", path, pkgRel)
			}
		}
	})
}

// TestNoFmtPrintInFeaturesOrGate enforces structured slog logging instead of
// fmt.Print* on the hot path and in feature packages.
func TestNoFmtPrintInFeaturesOrGate(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		if _, ok := oneOf(featurePackages, pkgRel); !ok && pkgRel != requestPathPackage && pkgRel != contractsPackage {
			return
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || ident.Name != "fmt" {
				return true
			}
			if strings.HasPrefix(sel.Sel.Name, "Print") {
				t.Errorf("%s: fmt.%s is forbidden in %s; use structured slog instead", path, sel.Sel.Name, pkgRel)
			}
			return true
		})
	})
}

// TestNoTimeSleepOnHotPath forbids blocking time.Sleep calls in feature
// packages and the contracts between modules.
func TestNoTimeSleepOnHotPath(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		if _, ok := oneOf(featurePackages, pkgRel); !ok && pkgRel != contractsPackage {
			return
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if ok && ident.Name == "time" && sel.Sel.Name == "Sleep" {
				t.Errorf("%s: time.Sleep is forbidden in %s; use context cancellation or tickers", path, pkgRel)
			}
			return true
		})
	})
}
