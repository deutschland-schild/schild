package gateway_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/deutschland-schild/schild/gateway/"

// codeFolders hold the code of the gateway: the public part of the core, the features, and what no
// module of a third party can import.
var codeFolders = []string{"core", "feature", "internal"}

// The packages the rules below are about. Each is named in full, so that
// TestNamedPackagesExist notices when one moves: a rule about a folder that is
// gone passes and checks nothing.
var (
	contractsPackage    = "core/modules"
	requestPathPackage  = "feature/hot_path/internal/request_path"
	hotPathPackage      = "feature/hot_path"
	corePackage         = "internal/core"
	storePackage        = "feature/storage/store"
	storedEventsPackage = "feature/events/stored_events"
	auditLogPackage     = "feature/audit_log"

	// featurePackages import of each other the contract only.
	featurePackages = []string{
		"feature/accesslock",
		"feature/allowlist",
		"feature/audit_log",
		"feature/behaviour",
		"feature/blocked_addresses",
		"feature/bots",
		"feature/certificates",
		"feature/cluster",
		"feature/crawlers",
		"feature/dynamic_routes",
		"feature/events",
		"feature/export",
		"feature/geo",
		"feature/hot_path",
		"feature/humancheck",
		"feature/jobs",
		"feature/metrics",
		"feature/preflight",
		"feature/released_clients",
		"feature/server_check",
		"feature/settings_introspection",
		"feature/setup_wizard",
		"feature/status_command",
		"feature/storage",
	}
	// hotPathPackages must reach neither the store nor the management APIs, and what lies
	// below them neither.
	hotPathPackages = []string{
		"feature/accesslock/internal/access_page",
		"feature/behaviour",
		"feature/behaviour/internal/behaviour_engine",
		"internal/lib/blockpage",
		"internal/core/caddy_config",
		"internal/core/caddymodule",
		"internal/lib/clientip",
		"internal/lib/decide",
		"internal/host/failopen",
		"feature/geo",
		"feature/hot_path",
		"feature/humancheck/internal/interstitial_page",
		"feature/metrics",
		"feature/monitoring",
		"internal/lib/pagekit",
		"feature/waf",
	}
	// notHotPath lie below one of the hotPathPackages and do more than answer
	// requests: the rule repositories load and store their rules in the background,
	// their exchange with the group runs there too, and the blocks of clients and
	// the exceptions from rules are stored there. The code of a feature also answers requests, in
	// called_from_hot_path.go: that it asks no database there, only a review sees.
	notHotPath = []string{
		"feature/behaviour/internal",
		"feature/behaviour/internal/stored_blocks",
		"feature/waf/internal",
		"feature/waf/internal/registry",
		"feature/waf/internal/rule_exceptions",
		"feature/waf/ruleset",
	}
	// managementPackages import of featurePackages the contract only.
	managementPackages = []string{
		"feature/agent_api",
		"feature/dashboard",
		"feature/integration_api",
	}
	// contractPackages are what a feature lets the others know of it. The feature
	// itself lies in internal below them. What only features need of each other lies
	// here, not in contractsPackage (TestCoreHoldsOnlyItsOwnContracts).
	contractPackages = []string{
		"feature/accesslock",
		"feature/agent_api",
		"feature/allowlist",
		"feature/audit_log",
		"feature/audit_log/outbox",
		"feature/behaviour",
		"feature/blocked_addresses",
		"feature/bots",
		"feature/cluster",
		"feature/crawlers",
		"feature/dashboard",
		"feature/dynamic_routes",
		"feature/events",
		"feature/events/stored_events",
		"feature/geo",
		"feature/hot_path",
		"feature/hot_path/hard_limits",
		"feature/humancheck",
		"feature/integration_api",
		"feature/jobs",
		"feature/metrics",
		"feature/monitoring",
		"feature/monitoring/reqring",
		"feature/preflight",
		"feature/released_clients",
		"feature/server_check",
		"feature/settings_introspection",
		"feature/storage",
		"feature/storage/retention",
		"feature/storage/store",
		"feature/storage/table_definitions",
		"feature/waf",
		"feature/waf/ruleset",
	}
	// modulePackages are the features that are modules: a build can leave
	// them out (RFC-0153, phase 4). TestModuleImports holds their rules.
	modulePackages = []string{
		"feature/accesslock",
		"feature/agent_api",
		"feature/allowlist",
		"feature/audit_log",
		"feature/behaviour",
		"feature/blocked_addresses",
		"feature/bots",
		"feature/certificates",
		"feature/cluster",
		"feature/crawlers",
		"feature/dashboard",
		"feature/dynamic_routes",
		"feature/events",
		"feature/export",
		"feature/geo",
		"feature/hot_path",
		"feature/humancheck",
		"feature/integration_api",
		"feature/jobs",
		"feature/metrics",
		"feature/monitoring",
		"feature/released_clients",
		"feature/server_check",
		"feature/settings_introspection",
		"feature/setup_wizard",
		"feature/status_command",
		"feature/storage",
		"feature/waf",
	}
	// contractsOnly are contracts between modules without a module: what asks for them is no
	// feature. The checks of feature/preflight are asked for by cmd/schild/internal/preflight.
	contractsOnly = []string{
		"feature/preflight",
	}
	// notYetModules lie in feature and keep no import rule yet.
	// TEMPORARY: a package leaves the list when it becomes a module
	// (RFC-0153, phase 4).
	notYetModules = []string{
		"feature/waf_crowdsec",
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

// featureOf returns the folder of feature that pkg is or lies in, ""
// for none.
func featureOf(pkg string) string {
	rest, ok := strings.CutPrefix(pkg, "feature/")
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
	named := slices.Concat([]string{contractsPackage, requestPathPackage, corePackage, storePackage, auditLogPackage}, featurePackages, hotPathPackages, notHotPath, managementPackages, contractPackages, modulePackages, notYetModules, publicCorePackages, slices.Collect(maps.Keys(corePackagesStillOpen)), librariesOfFeatures)
	agent, err := parser.ParseFile(token.NewFileSet(), "cmd/schild-agent/main_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fromAgent := 0
	ast.Inspect(agent, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(s, modulePrefix) {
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
	// The other way round: no folder of feature is without a rule by
	// accident.
	for _, dir := range featureFolders(t) {
		if !slices.Contains(slices.Concat(featurePackages, managementPackages, hotPathPackages, notYetModules), filepath.ToSlash(dir)) {
			t.Errorf("%s is in none of the lists of this file", dir)
		}
	}
}

// featureFolders are the folders of feature, one per feature. A folder whose name starts
// with a dot or an underscore is none: Go builds no package from it, and tools leave such folders
// in a checkout.
func featureFolders(t *testing.T) []string {
	t.Helper()
	all, err := filepath.Glob("feature/*")
	if err != nil {
		t.Fatalf("feature: %v", err)
	}
	var folders []string
	for _, folder := range all {
		if name := filepath.Base(folder); !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_") {
			folders = append(folders, folder)
		}
	}
	if len(folders) == 0 {
		t.Fatal("feature: no folders")
	}
	return folders
}

// walkCode is walkNonTestGoFiles for all codeFolders.
func walkCode(t *testing.T, fn func(path, pkgRel string, file *ast.File)) {
	t.Helper()
	for _, folder := range codeFolders {
		walkNonTestGoFiles(t, folder, fn)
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
	walkCode(t, func(path, pkgRel string, file *ast.File) {
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !strings.HasPrefix(importPath, modulePrefix) {
				continue
			}
			target := strings.TrimPrefix(importPath, modulePrefix)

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
			//
			// CalledFromHotPath of a feature takes what the hot path knows of a request, and that has
			// the types of the factsOfRequests.
			//
			// The queries of the stored events have the conditions of the indexes, which stand with
			// the tables of the same feature. The outbox of the audit log works with its own rows,
			// which nobody else has to see.
			ownTables := pkgRel == storedEventsPackage && target == "feature/events/internal/events_tables" ||
				pkgRel == "feature/audit_log/outbox" && target == "feature/audit_log/internal/outbox_rows"
			nameable := ownTables || target == storePackage || target == storedEventsPackage || target == auditLogPackage ||
				target == hotPathPackage || pkgRel == hotPathPackage && slices.Contains(factsOfRequests, target)
			if slices.Contains(contractPackages, pkgRel) && !slices.Contains(notYetModules, pkgRel) && (strings.HasPrefix(target, "feature/") && !ownContract && !nameable || target == corePackage) {
				t.Errorf("%s: the contract %s must not import %s", path, pkgRel, target)
			}

			// Rule 3: the hot path imports neither the SQLite store, nor the stored events, nor a management API.
			// What a feature does with every request lies in its own code: that it asks no database there,
			// only a review sees (notHotPath).
			_, toManagement := oneOf(managementPackages, target)
			_, onHotPath := oneOf(hotPathPackages, pkgRel)
			if onHotPath && !slices.Contains(notHotPath, pkgRel) && !isTestPackage(pkgRel) && (target == storePackage || target == storedEventsPackage || toManagement) {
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
	"cmd/schild-agent -> feature/server_check/host_cli":     "never: schild-agent is a program of its own that no build of the gateway contains, and its main_test.go says what it may link",
	"cmd/schild -> feature/setup_wizard/caddymodule":        "never: `schild init` sets up the service of the schild binary, a Caddy with the plugin has none",
	"cmd/schild -> feature/status_command/caddymodule":      "never: the commands are those of the schild binary, a Caddy with the plugin has none",
	"feature/waf/internal/registry -> feature/waf_crowdsec": "when the crowdsec rules are a module",
}

// TestModuleImports: a module can be left out of a build. Nobody imports it
// but its own packages and the list of a build; its contract is there for all.
// The module imports of other features the contracts only, not the app, and
// speaks to Caddy in its package caddymodule only. Its settings have the type of Caddy for a
// length of time, caddy.Duration, so config may import that package.
//
// The harness of the tests looks into every module. No build has it, because only tests
// import it.
func TestModuleImports(t *testing.T) {
	// The settings of the storage lie with what people change of them in the dashboard.
	const settingsOfTheStorage = "feature/storage/retention"
	const harness = "internal/apptest"
	used := map[string]bool{}
	for _, root := range slices.Concat(codeFolders, []string{"caddyplugin", "cmd"}) {
		walkNonTestGoFiles(t, root, func(path, pkgRel string, file *ast.File) {
			if strings.HasPrefix(pkgRel, "internal/tools/") {
				return // programs for the build, no part of the gateway
			}
			own, inModule := oneOf(modulePackages, pkgRel)
			inHarness := pkgRel == harness || strings.HasPrefix(pkgRel, harness+"/")
			for _, imp := range file.Imports {
				target, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				if target := strings.TrimPrefix(target, modulePrefix); !inHarness && (target == harness || strings.HasPrefix(target, harness+"/")) {
					t.Errorf("%s: only tests import %s", path, target)
				}
				if inModule && strings.HasPrefix(target, "github.com/caddyserver/") && pkgRel != own+"/caddymodule" &&
					!((pkgRel == own+"/config" || pkgRel == settingsOfTheStorage) && target == "github.com/caddyserver/caddy/v2") {
					t.Errorf("%s: only %s/caddymodule imports Caddy (config: caddy/v2 for caddy.Duration)", path, own)
				}
				target, ours := strings.CutPrefix(target, modulePrefix)
				if !ours {
					continue
				}
				pair := pkgRel + " -> " + target
				if _, ok := moduleImportsForNow[pair]; ok {
					used[pair] = true
					continue
				}
				if other, ok := oneOf(modulePackages, target); ok && other != own && !inHarness && pkgRel != "caddyplugin/standard" && pkgRel != "caddyplugin/waf" && !slices.Contains(contractPackages, target) {
					t.Errorf("%s: %s is a module, a build can leave it out", path, target)
				}
				if inModule && (target == corePackage || strings.HasPrefix(target, "feature/") && !strings.HasPrefix(target+"/", own+"/") && !slices.Contains(contractPackages, target)) {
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

// factsOfRequests are the features whose type stands in hot_path.RequestFacts. So the contract
// of the hot path names them, and they need nothing of the hot path (RFC-0174, 3.6).
var factsOfRequests = []string{
	"feature/allowlist",
	"feature/geo",
}

// TestHotPathImportsContractsOnly: of every other feature the hot path imports only the top
// package (RFC-0174, AC-2). So a build can leave the feature out, and what runs with a request
// stands in its CalledFromHotPath.
func TestHotPathImportsContractsOnly(t *testing.T) {
	imported := map[string]bool{}
	for _, file := range parseGateway(t).code("feature/hot_path", true) {
		for _, spec := range file.syntax.Imports {
			target := strings.TrimPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix)
			feature := featureOf(target)
			if feature == "" || feature == "hot_path" {
				continue
			}
			imported[target] = true
			if target != "feature/"+feature {
				t.Errorf("%s: the hot path imports %s, and may import only feature/%s (CODING_GUIDELINES.md, section 8)", file.position(spec), target, feature)
			}
		}
	}
	if len(imported) == 0 {
		t.Error("the hot path imports no feature: the test does not see them any more")
	}
}

// TestCalledFromHotPathIsTheOnlyWay: what runs with every request stands in one interface of the
// top package of a feature, in called_from_hot_path.go, so a search for the name shows all of it.
// The code lies in internal, and no folder is made for the hot path (RFC-0174, AC-2).
func TestCalledFromHotPathIsTheOnlyWay(t *testing.T) {
	interfaces := 0
	for _, file := range parseGateway(t).files {
		if filepath.Base(file.folder) == "for_hot_path" {
			t.Errorf("%s: no folder has the name for_hot_path: put the code into internal of the feature (CODING_GUIDELINES.md, section 8)", file.folder)
		}
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			spec, ok := node.(*ast.TypeSpec)
			if !ok || spec.Name.Name != "CalledFromHotPath" {
				return true
			}
			interfaces++
			if want := "feature/" + featureOf(file.folder); file.folder != want || filepath.Base(file.path) != "called_from_hot_path.go" {
				t.Errorf("%s: CalledFromHotPath belongs into %s/called_from_hot_path.go", file.position(spec), want)
			}
			return true
		})
	}
	if interfaces == 0 {
		t.Error("no feature has the interface CalledFromHotPath: the test does not see them any more")
	}
}

// TestClusterNamesNoFeature: the group knows the mesh and its members, and nothing of what
// travels between them (RFC-0174, 3.3). What a feature shares it brings itself, in its
// internal/for_cluster.go. So a build can leave the feature out, and a new one needs no change in cluster.
//
// The storage is no such feature: every build has it, it shares nothing itself, and the group
// reads and writes the shared rows in it. Nor is the hot path: the group
// reports whether requests can be inspected. Nor is the audit log: the group writes entries about
// its own members.
//
// TEMPORARY: the group hands on the events and the entries of the audit log itself, because its
// heads say how far a member is with them. That leaves when each exchange lies in
// internal/for_cluster.go of its feature.
func TestClusterNamesNoFeature(t *testing.T) {
	notShared := []string{"", "cluster", "storage", "hot_path", "audit_log", "events"}
	walkNonTestGoFiles(t, "feature/cluster", func(path, _ string, file *ast.File) {
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if feature := featureOf(strings.TrimPrefix(target, modulePrefix)); !slices.Contains(notShared, feature) {
				t.Errorf("%s: imports %s; let %s bring it in feature/%s/internal/for_cluster.go", path, target, feature, feature)
			}
		}
	})
}

// TestMonitoringNamesNoServerCheck: the monitoring says in its own contract what it wants to
// know of the server (monitoring.ProvidesOperatingSystemSource), and server_check answers in
// internal/for_monitoring.go (RFC-0174, 3.11).
func TestMonitoringNamesNoServerCheck(t *testing.T) {
	walkNonTestGoFiles(t, "feature/monitoring", func(path, _ string, file *ast.File) {
		for _, imp := range file.Imports {
			target, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if featureOf(strings.TrimPrefix(target, modulePrefix)) == "server_check" {
				t.Errorf("%s: imports %s; let server_check bring it in feature/server_check/internal/for_monitoring.go", path, target)
			}
		}
	})
}

// isTestPackage reports whether pkg is what a feature offers the tests of others:
// feature/<name>/<name>test with what lies below it, and audittest of the audit log.
func isTestPackage(pkg string) bool {
	feature := featureOf(pkg)
	return feature != "" && (strings.HasPrefix(pkg+"/", "feature/"+feature+"/"+feature+"test/") || pkg == "feature/audit_log/audittest")
}

// TestTestPackagesAreForTests: what a feature offers the tests of others is imported by tests, by
// their harness, by another such package and by the programs for the build. So no gateway has it.
func TestTestPackagesAreForTests(t *testing.T) {
	imported := 0
	for _, file := range parseGateway(t).files {
		for _, spec := range file.syntax.Imports {
			target, ours := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix)
			if !ours || !isTestPackage(target) {
				continue
			}
			imported++
			if !file.isTest && !isTestPackage(file.folder) && !strings.HasPrefix(file.folder+"/", "internal/apptest/") && !strings.HasPrefix(file.folder, "internal/tools/") {
				t.Errorf("%s: %s is for tests only", file.position(spec), target)
			}
		}
	}
	if imported == 0 {
		t.Error("nothing imports a test package of a feature: the test does not see them any more")
	}
}

// TestNoInitInFeaturesOrApp enforces explicit wiring instead of hidden init()
// registration magic in the app, the featurePackages and the contracts between modules.
func TestNoInitInFeaturesOrApp(t *testing.T) {
	walkCode(t, func(path, pkgRel string, file *ast.File) {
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
	walkCode(t, func(path, pkgRel string, file *ast.File) {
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
	walkCode(t, func(path, pkgRel string, file *ast.File) {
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
