package gateway_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The rules of CODING_GUIDELINES.md, section 8, as far as a test can read them from
// the source. feature/export is the model.

// notYetInShape are the features that still look different.
//
// TEMPORARY: a feature leaves the list when it has the shape (RFC-0153, phase 4).
// The test fails for one that has it and is still listed, so the list only shrinks.
var notYetInShape = []string{
	"storage",
	"waf_crowdsec",
}

// exportsMoreThanNeeded are packages that moved into a feature together with exported
// names nobody else uses. All other rules hold for them.
//
// TEMPORARY: a package leaves the list when those names are private. The test fails for
// one that has none left and is still listed, so the list only shrinks. The contract of
// hot_path is here for another reason: its stages wait for the features that bring them
// (RFC-0174).
var exportsMoreThanNeeded = []string{
	"internal/feature/hot_path",
	"internal/feature/hot_path/impl/admission/memlimit",
	"internal/feature/hot_path/impl/gate",
	"internal/feature/servercheck/host_agent",
	"internal/feature/servercheck/host_check",
	"internal/feature/servercheck/host_cli",
	"internal/feature/servercheck/host_setup",
}

// otherCaddyModules are types a feature registers besides its factory, because Caddy
// itself loads them.
var otherCaddyModules = map[string]string{
	"cluster": "ClusterStorage", // caddy.storage.schild_cluster, the certificates of a group
}

// commandsOnly are features without a part in the running gateway: caddymodule registers
// their commands, and there is no service.
var commandsOnly = []string{
	"setup_wizard",
}

// forFolders are what a feature can add something to: the APIs, the group of gateways, and
// the storage of the core.
var forFolders = []string{"for_agent_api", "for_cluster", "for_dashboard_api", "for_integration_api", "for_storage"}

// TestFeatureShape: go test -run TestFeatureShape -v . also says what each feature of
// the list still lacks.
func TestFeatureShape(t *testing.T) {
	source := parseGateway(t)
	folders, err := filepath.Glob("internal/feature/*")
	if err != nil || len(folders) == 0 {
		t.Fatalf("internal/feature: %v, %d folders", err, len(folders))
	}
	var names []string
	for _, folder := range folders {
		name := filepath.Base(folder)
		names = append(names, name)
		t.Run(name, func(t *testing.T) {
			problems := source.featureProblems(name)
			if !slices.Contains(notYetInShape, name) {
				for _, problem := range problems {
					t.Errorf("%s: %s (CODING_GUIDELINES.md, section 8)", name, problem)
				}
				return
			}
			if len(problems) == 0 {
				t.Errorf("%s has the shape: take it off the list notYetInShape", name)
			}
			for _, problem := range problems {
				t.Logf("still to do: %s", problem)
			}
		})
	}
	for _, name := range notYetInShape {
		if !slices.Contains(names, name) {
			t.Errorf("notYetInShape names %s, and there is no such feature", name)
		}
	}
}

// TestInterfaceGuardsAreLast holds for the whole gateway, not only for features.
func TestInterfaceGuardsAreLast(t *testing.T) {
	guards := 0
	for _, file := range parseGateway(t).files {
		if file.isTest {
			continue
		}
		var first ast.Decl
		for _, decl := range file.syntax.Decls {
			switch {
			case len(guardsOf(decl)) > 0:
				guards++
				if first == nil {
					first = decl
				}
			case first != nil:
				t.Errorf("%s: an interface guard stands before other code, move it to the end of the file (CODING_GUIDELINES.md, section 7)", file.position(first))
				first = nil
			}
		}
	}
	if guards == 0 {
		t.Error("no interface guard found: the test does not see them any more")
	}
}

// TestStateLiesInAStatePool: what outlives a reload lies in a state_pool.StatePool, which
// knows the key, and whose state the core gives back. A module that does it by hand can
// take a wrong key, or never close its state.
func TestStateLiesInAStatePool(t *testing.T) {
	const rule = "(CODING_GUIDELINES.md, section 9)"
	pools := 0
	for _, file := range parseGateway(t).files {
		if file.isTest {
			continue
		}
		feature := strings.HasPrefix(file.folder, "internal/feature/")
		inCaddyModule := feature && filepath.Base(file.folder) == "caddymodule"
		atTop := map[ast.Node]bool{}
		for _, decl := range file.syntax.Decls {
			if function, ok := decl.(*ast.FuncDecl); ok {
				if inCaddyModule && function.Recv != nil && function.Name.Name == "Cleanup" {
					t.Errorf("%s: a module has no Cleanup: a StatePool gives its state back, and Stop ends its work %s", file.position(function), rule)
				}
				continue
			}
			for _, spec := range decl.(*ast.GenDecl).Specs {
				if spec, ok := spec.(*ast.ValueSpec); ok {
					for _, value := range spec.Values {
						atTop[value] = true
					}
				}
			}
		}
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.SelectorExpr:
				if name := selectorText(node); (name == "caddy.NewUsagePool" || name == "caddy.UsagePool") && file.folder != "internal/core/state_pool" && file.folder != "caddyplugin" {
					t.Errorf("%s: take a state_pool.StatePool instead of %s %s", file.position(node), name, rule)
				}
			case *ast.CallExpr:
				made, ok := node.Fun.(*ast.IndexExpr)
				if !ok || selectorText(made.X) != "state_pool.New" {
					return true
				}
				pools++
				if !inCaddyModule || !atTop[node] {
					t.Errorf("%s: a StatePool is a package variable in the caddymodule of a feature, or a reload does not find the state again %s", file.position(node), rule)
				}
			}
			return true
		})
	}
	if pools == 0 {
		t.Error("no StatePool found: the test does not see them any more")
	}
}

// askedOfAnyModule are the interfaces of internal/core/modules, each with why it is no
// matter of a single feature. An interface that only one feature can fulfil lies in
// feature/<name>, also when the core or the gate asks it.
var askedOfAnyModule = map[string]string{
	"SchildServiceFactory":      "every module is one",
	"SchildService":             "every module builds one",
	"AddsSiteBlocks":            "any module may add websites, today only dynamic_routes does",
	"AnswersCalls":              "every module with a server of its own",
	"ChangesCaddyConfig":        "any module may have a part in the config of Caddy",
	"ChecksCaddyConfig":         "any module may refuse a config of Caddy",
	"ConnectsToOthers":          "any module may call others",
	"EventLogObserver":          "any module may follow the event log",
	"Guard":                     "any module may answer a request itself, today only accesslock does",
	"HasOwnListener":            "agentapi and integrationapi",
	"HasPreflightLines":         "any module may check its host, today only geo does",
	"HasWebsiteSettings":        "crawlers and humancheck",
	"LoadsSiteBlocks":           "belongs to AddsSiteBlocks",
	"LoadsStoredState":          "any module may have stored something",
	"LocksWebsites":             "any module may keep visitors out of a website, today only accesslock does",
	"PausesChangesDuringReload": "any module may have changes that a reload must not meet, today only accesslock does",
	"RunningCaddyfile":          "the core fulfils it",
	"TakesSettings":             "behaviour and monitoring",
	"ReleasedClients":           "TEMPORARY: the core fulfils it, until the released clients belong to a module",
	"EditsReleasedClients":      "TEMPORARY: as ReleasedClients",
}

// askedInARequest are the types of internal/core/modules that the gate and the features
// hand each other during a request. The core asks for none of them any more.
//
// TEMPORARY: each leaves with the feature that gets its stage, whose contract lies in
// feature/hot_path (RFC-0174). The test fails for one that is gone or that the core needs,
// so the list only shrinks.
var askedInARequest = []string{"GeoInfo", "Guard", "GuardAnswer", "GuardRequest", "Refusal"}

// TestCoreHoldsOnlyItsOwnContracts: internal/core/modules has what the core asks any
// module, or gives them. A type that only features use, or an interface that only one
// feature can fulfil, lies in feature/<name> of the one that offers it.
func TestCoreHoldsOnlyItsOwnContracts(t *testing.T) {
	const contracts = "internal/core/modules"
	source := parseGateway(t)
	uses := map[string][]string{} // of each type, the other ones it is made of
	named := map[string]bool{}    // by a feature
	var interfaces []string
	for _, file := range source.files {
		if file.isTest || !strings.HasPrefix(file.folder, "internal/feature/") {
			continue
		}
		for _, name := range contractsNamedIn(file) {
			named[name] = true
		}
	}
	for _, file := range source.code(contracts, false) {
		for _, spec := range file.types() {
			uses[spec.Name.Name] = nil
			if _, ok := spec.Type.(*ast.InterfaceType); ok {
				interfaces = append(interfaces, spec.Name.Name)
			}
		}
	}
	if len(uses) == 0 {
		t.Fatalf("no types in %s: the test does not see them any more", contracts)
	}
	for _, file := range source.code(contracts, false) {
		for _, spec := range file.types() {
			ast.Inspect(spec.Type, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.InterfaceType:
					// The core asks one interface and features another that is embedded in it:
					// then that one is theirs.
					node.Methods.List = slices.DeleteFunc(node.Methods.List, func(field *ast.Field) bool {
						embedded, ok := field.Type.(*ast.Ident)
						return ok && len(field.Names) == 0 && named[embedded.Name]
					})
				case *ast.Field: // its name may be that of a type as well
					node.Names = nil
				case *ast.Ident:
					if _, ok := uses[node.Name]; ok {
						uses[spec.Name.Name] = append(uses[spec.Name.Name], node.Name)
					}
				}
				return true
			})
		}
	}
	needed := map[string]bool{}
	var need func(name string)
	need = func(name string) {
		if _, ok := uses[name]; !ok || needed[name] {
			return
		}
		needed[name] = true
		for _, other := range uses[name] {
			need(other)
		}
	}
	for _, file := range source.files {
		if file.isTest || file.folder == contracts || strings.HasPrefix(file.folder, "internal/feature/") || strings.HasPrefix(file.folder, "internal/apptest") {
			continue
		}
		for _, name := range contractsNamedIn(file) {
			need(name)
		}
	}
	for _, name := range interfaces {
		if askedOfAnyModule[name] == "" {
			t.Errorf("modules.%s is an interface askedOfAnyModule does not name: if only one feature can fulfil it, move it to feature/<name> (CODING_GUIDELINES.md, section 8)", name)
		}
	}
	for name := range askedOfAnyModule {
		if !slices.Contains(interfaces, name) {
			t.Errorf("askedOfAnyModule names modules.%s, and there is no such interface", name)
		}
	}
	for _, name := range askedInARequest {
		if _, ok := uses[name]; !ok || needed[name] {
			t.Errorf("askedInARequest names modules.%s, which is gone or needed by the core: take it off the list", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(uses)) {
		if ast.IsExported(name) && !needed[name] && !slices.Contains(askedInARequest, name) {
			t.Errorf("modules.%s is used by features only: move it to feature/<name> of the one that offers it (CODING_GUIDELINES.md, section 8)", name)
		}
	}
}

// coreStillImports are the features each package of the core still imports.
//
// TEMPORARY: the list only shrinks. The test fails for a new import, and for one that is
// gone and still listed.
//
// The storage is on it for each package that keeps something of its own in schild.db. It
// goes with the events, the audit log and the incidents, which become modules, and with
// the tables, which go to their owners.
var coreStillImports = map[string][]string{
	"internal/core":                        {"agentapi", "allowlist", "behaviour", "bots", "cluster", "dashboard", "hot_path", "metrics", "monitoring", "storage", "waf"},
	"internal/core/auditlog":               {"storage"},
	"internal/core/auditlog/audit_command": {"storage"},
	"internal/core/caddymodule":            {"hot_path"},
	"internal/core/diskbudget":             {"monitoring"},
	"internal/core/caddy_config":           {"cluster", "hot_path"},
	"internal/core/command_line":           {"storage"},
	"internal/core/dashboard_access":       {"storage"},
	"internal/core/eventlog":               {"metrics", "storage"},
	"internal/core/gateway_of_config":      {"cluster", "hot_path"},
	"internal/core/modules":                {"storage"},
	"internal/core/released_clients":       {"storage"},
	"internal/core/start_checks":           {"dashboard", "monitoring", "storage"},
	"internal/core/state_pool":             {"storage"},
	"internal/core/status_command":         {"allowlist", "dashboard", "storage"},
	"internal/core/storage/retention":      {"storage"},
}

// TestCoreImportsNoFeature: the core asks modules only what any module could answer
// (internal/core/modules). What only one feature can do, that feature does itself.
func TestCoreImportsNoFeature(t *testing.T) {
	imported := map[string]map[string]bool{}
	for _, file := range parseGateway(t).files {
		if file.isTest || file.folder != "internal/core" && !strings.HasPrefix(file.folder, "internal/core/") {
			continue
		}
		for _, spec := range file.syntax.Imports {
			feature, ok := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix+"internal/feature/")
			if !ok {
				continue
			}
			feature, _, _ = strings.Cut(feature, "/")
			if imported[file.folder] == nil {
				imported[file.folder] = map[string]bool{}
			}
			imported[file.folder][feature] = true
			if !slices.Contains(coreStillImports[file.folder], feature) {
				t.Errorf("%s: the core imports the feature %s (CODING_GUIDELINES.md, section 8)", file.position(spec), feature)
			}
		}
	}
	for folder, features := range coreStillImports {
		for _, feature := range features {
			if !imported[folder][feature] {
				t.Errorf("%s does not import %s any more: take it off the list coreStillImports", folder, feature)
			}
		}
	}
}

// hotPathStillImports are the features whose contracts the hot path still asks.
//
// TEMPORARY: a feature leaves the list when it brings its stage into its folder for_hot_path
// and the hot path calls the interface it defines itself (RFC-0174). The test fails for a
// new import, and for one that is gone and still listed, so the list only shrinks.
//
// The storage is on it for the rows of the incidents and the released clients.
var hotPathStillImports = []string{"allowlist", "behaviour", "bots", "cluster", "crawlers", "geo", "humancheck", "metrics", "monitoring", "storage", "waf"}

// TestHotPathImportsNoFeature: the hot path says what a stage is, and imports none.
func TestHotPathImportsNoFeature(t *testing.T) {
	imported := map[string]bool{}
	for _, file := range parseGateway(t).files {
		if file.isTest || file.folder != "internal/feature/hot_path" && !strings.HasPrefix(file.folder, "internal/feature/hot_path/") {
			continue
		}
		for _, spec := range file.syntax.Imports {
			feature := featureOf(strings.TrimPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix))
			if feature == "" || feature == "hot_path" {
				continue
			}
			imported[feature] = true
			if !slices.Contains(hotPathStillImports, feature) {
				t.Errorf("%s: the hot path imports the feature %s (CODING_GUIDELINES.md, section 8)", file.position(spec), feature)
			}
		}
	}
	for _, feature := range hotPathStillImports {
		if !imported[feature] {
			t.Errorf("the hot path does not import %s any more: take it off the list hotPathStillImports", feature)
		}
	}
}

// TestModulesAreLookedUpOnlyAtTheStart: a service finds the other modules in Connect and
// keeps them in fields, so that no request and no call searches for one. The core does it
// where it makes the modules.
func TestModulesAreLookedUpOnlyAtTheStart(t *testing.T) {
	for _, file := range parseGateway(t).files {
		if file.isTest || file.path == "internal/core/modules.go" {
			continue
		}
		for _, declaration := range file.syntax.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Recv != nil && function.Name.Name == "Connect" {
				continue
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					if name := selectorText(selector); slices.Contains([]string{"modules.FindRequired", "modules.FindOrAbsent", "modules.All"}, name) {
						t.Errorf("%s: %s outside of Connect (CODING_GUIDELINES.md, section 8)", file.position(node), name)
					}
				}
				return true
			})
		}
	}
}

// contractsNamedIn are the names of internal/core/modules in file.
func contractsNamedIn(file *sourceFile) (names []string) {
	ast.Inspect(file.syntax, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if name, ok := strings.CutPrefix(selectorText(selector), "modules."); ok {
				names = append(names, name)
			}
		}
		return true
	})
	return names
}

// TestNoPackageNamedAfterAPattern: a folder says what is in it (CODING_GUIDELINES.md,
// section 6).
func TestNoPackageNamedAfterAPattern(t *testing.T) {
	forbidden := []string{"common", "dto", "dtos", "helper", "helpers", "manager", "managers", "misc", "model", "models", "service", "services", "types", "util", "utils"}
	for _, file := range parseGateway(t).files {
		if name := filepath.Base(file.folder); slices.Contains(forbidden, name) {
			t.Errorf("%s: %q does not say what is in the package (CODING_GUIDELINES.md, section 6)", file.path, name)
		}
	}
}

// TestPackageNotesAreComplete: the package browser of the website has a line for
// every package below internal.
func TestPackageNotesAreComplete(t *testing.T) {
	const notes = "../site/app/utils/packageNotes.ts"
	text, err := os.ReadFile(notes)
	if os.IsNotExist(err) {
		t.Skip("the gateway without the website")
	}
	if err != nil {
		t.Fatal(err)
	}
	noted := map[string]bool{}
	for _, match := range regexp.MustCompile(`(?m)^  '?([a-z0-9_/]+)'?: '`).FindAllStringSubmatch(string(text), -1) {
		noted[match[1]] = true
	}
	packages := map[string]bool{}
	for _, file := range parseGateway(t).files {
		if name, below := strings.CutPrefix(file.folder, "internal/"); below && !file.isTest {
			packages[name] = true
		}
	}
	for name := range packages {
		if !noted[name] {
			t.Errorf("%s has no line for the package %s", notes, name)
		}
	}
	for name := range noted {
		if !packages[name] {
			t.Errorf("%s has a line for %s, and there is no such package", notes, name)
		}
	}
}

type gatewaySource struct {
	files []*sourceFile
	// used are the names that code in another folder takes from a package, as
	// "internal/lib/redact.Path".
	used map[string]bool
}

type sourceFile struct {
	path, folder string
	isTest       bool
	syntax       *ast.File
	positions    *token.FileSet
}

func (f *sourceFile) position(node ast.Node) string { return f.positions.Position(node.Pos()).String() }

func parseGateway(t *testing.T) *gatewaySource {
	t.Helper()
	source := &gatewaySource{used: map[string]bool{}}
	positions := token.NewFileSet()
	for _, root := range []string{"internal", "caddyplugin", "cmd"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			syntax, err := parser.ParseFile(positions, path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			path = filepath.ToSlash(path)
			file := &sourceFile{path: path, folder: filepath.ToSlash(filepath.Dir(path)), isTest: strings.HasSuffix(path, "_test.go"), syntax: syntax, positions: positions}
			source.files = append(source.files, file)
			source.addUsedNames(file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return source
}

func (s *gatewaySource) addUsedNames(file *sourceFile) {
	imported := map[string]string{}
	for _, spec := range file.syntax.Imports {
		folder, ours := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix)
		if !ours || folder == file.folder {
			continue
		}
		name := filepath.Base(folder)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imported[name] = folder
	}
	ast.Inspect(file.syntax, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if name, ok := selector.X.(*ast.Ident); ok && imported[name.Name] != "" {
				s.used[imported[name.Name]+"."+selector.Sel.Name] = true
			}
		}
		return true
	})
}

// code are the files of a folder without the tests, and of those below it too when
// deep is set.
func (s *gatewaySource) code(folder string, deep bool) []*sourceFile {
	var files []*sourceFile
	for _, file := range s.files {
		if !file.isTest && (file.folder == folder || deep && strings.HasPrefix(file.folder, folder+"/")) {
			files = append(files, file)
		}
	}
	return files
}

func (s *gatewaySource) featureProblems(name string) []string {
	folder := "internal/feature/" + name
	var problems []string
	for _, part := range []string{folder, folder + "/impl", folder + "/caddymodule"} {
		if len(s.code(part, false)) == 0 {
			problems = append(problems, "there is no package "+part)
		}
	}
	problems = append(problems, s.packageCommentProblems(name, folder)...)
	problems = append(problems, s.forFolderProblems(folder)...)
	if slices.Contains(commandsOnly, name) {
		if !s.registersCommand(folder + "/caddymodule") {
			problems = append(problems, "caddymodule registers no command")
		}
	} else {
		problems = append(problems, s.factoryAndServiceProblems(name, folder)...)
	}
	tolerated := map[string]int{}
	for _, file := range s.code(folder, true) {
		problems = append(problems, file.genericTypeNames()...)
		problems = append(problems, file.orderProblems()...)
		if file.folder == folder+"/caddymodule" { // Caddy takes the factory, by its registration
			continue
		}
		needless := s.needlesslyExported(file)
		if slices.Contains(exportsMoreThanNeeded, file.folder) {
			tolerated[file.folder] += len(needless)
			continue
		}
		problems = append(problems, needless...)
	}
	for _, listed := range exportsMoreThanNeeded {
		if (listed == folder || strings.HasPrefix(listed, folder+"/")) && tolerated[listed] == 0 {
			problems = append(problems, listed+" exports nothing needlessly: take it off the list exportsMoreThanNeeded")
		}
	}
	return problems
}

// packageCommentProblems: a feature has one package comment, in the doc.go at its top. That
// of caddymodule only says under which name the module is registered.
func (s *gatewaySource) packageCommentProblems(name, folder string) []string {
	var problems []string
	commented := func(part string) (files []string) {
		for _, file := range s.code(part, false) {
			if file.syntax.Doc != nil {
				files = append(files, file.path)
			}
		}
		return files
	}
	if files := commented(folder); !slices.Equal(files, []string{folder + "/doc.go"}) {
		problems = append(problems, fmt.Sprintf("the package comment lies in %q, it has to be doc.go alone", files))
	}
	if len(commented(folder+"/caddymodule")) == 0 {
		problems = append(problems, "no package comment in "+folder+"/caddymodule")
	}
	if len(commented(folder+"/impl")) > 0 {
		problems = append(problems, "impl has a package comment, it belongs into the doc.go of the feature")
	}
	return problems
}

// forFolderProblems: what lies in for_<name> translates between the feature and another
// one. It knows the interface of the feature, and no impl.
func (s *gatewaySource) forFolderProblems(folder string) []string {
	var problems []string
	for _, file := range s.code(folder, true) {
		part, _, _ := strings.Cut(strings.TrimPrefix(file.folder, folder+"/"), "/")
		if !strings.HasPrefix(part, "for_") {
			continue
		}
		if !slices.Contains(forFolders, part) {
			problems = append(problems, fmt.Sprintf("%s: %s is none of %q", file.path, part, forFolders))
		}
		for _, spec := range file.syntax.Imports {
			target, ours := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix+"internal/feature/")
			if ours && slices.Contains(strings.Split(target, "/"), "impl") {
				problems = append(problems, fmt.Sprintf("%s: %s must not import an impl, only the interface of its feature", file.position(spec), part))
			}
		}
	}
	return problems
}

func (s *gatewaySource) registersCommand(folder string) (found bool) {
	for _, file := range s.code(folder, false) {
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			found = found || ok && selectorText(call.Fun) == "command_line.Register"
			return true
		})
	}
	return found
}

func (s *gatewaySource) factoryAndServiceProblems(name, folder string) []string {
	var registered []string
	var id, factoryGuard bool
	built := map[string]bool{} // what Build calls of impl
	for _, file := range s.code(folder+"/caddymodule", false) {
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.CallExpr:
				if selector, ok := node.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "RegisterModule" && len(node.Args) == 1 {
					if made, ok := node.Args[0].(*ast.CallExpr); ok && len(made.Args) == 1 {
						if made := typeName(made.Args[0]); made != otherCaddyModules[name] {
							registered = append(registered, made)
						}
					}
				}
			case *ast.BasicLit:
				id = id || node.Value == `"schild.`+name+`"`
			case *ast.FuncDecl:
				if node.Name.Name == "Build" && node.Recv != nil {
					ast.Inspect(node, func(inner ast.Node) bool {
						if selector, ok := inner.(*ast.SelectorExpr); ok && typeName(selector.X) == "impl" {
							built[selector.Sel.Name] = true
						}
						return true
					})
				}
			}
			return true
		})
	}
	var problems []string
	prefix := ""
	if len(registered) == 1 {
		prefix, _ = strings.CutSuffix(registered[0], "ServiceFactory")
	}
	if !strings.EqualFold(prefix, strings.ReplaceAll(name, "_", "")) {
		return append(problems, fmt.Sprintf("caddymodule registers %q, it has to be one type, <Name>ServiceFactory", registered))
	}
	if !id {
		problems = append(problems, "the ID of the Caddy module is not schild."+name)
	}
	service := prefix + "Service"
	if !built["New"+service] {
		problems = append(problems, "Build does not call impl.New"+service)
	}
	for _, file := range s.code(folder+"/caddymodule", false) {
		factoryGuard = factoryGuard || file.hasGuard("SchildServiceFactory", registered[0])
	}
	if !factoryGuard {
		problems = append(problems, fmt.Sprintf("no guard: var _ modules.SchildServiceFactory = (*%s)(nil)", registered[0]))
	}
	var hasType, hasConstructor, serviceGuard bool
	for _, file := range s.code(folder+"/impl", false) {
		hasType = hasType || file.declares(service)
		hasConstructor = hasConstructor || file.declares("New"+service)
		serviceGuard = serviceGuard || file.hasGuard("SchildService", service)
	}
	if !hasType || !hasConstructor {
		problems = append(problems, fmt.Sprintf("impl has no type %s with a New%s", service, service))
	} else if !serviceGuard {
		problems = append(problems, fmt.Sprintf("no guard: var _ modules.SchildService = (*%s)(nil)", service))
	}
	return problems
}

func (f *sourceFile) genericTypeNames() []string {
	var problems []string
	for _, spec := range f.types() {
		if slices.Contains([]string{"Answer", "Data", "Entry", "Info", "Manager", "Service", "Verdict"}, spec.Name.Name) {
			problems = append(problems, fmt.Sprintf("%s: the type name %s alone says nothing", f.position(spec), spec.Name.Name))
		}
	}
	return problems
}

// orderProblems: a type comes first, then the functions that build it, then its
// methods. Only what lies in one file is compared.
func (f *sourceFile) orderProblems() []string {
	var problems []string
	declared, firstMethod := map[string]token.Pos{}, map[string]token.Pos{}
	for _, spec := range f.types() {
		declared[spec.Name.Name] = spec.Pos()
	}
	for _, decl := range f.syntax.Decls {
		if function, ok := decl.(*ast.FuncDecl); ok && function.Recv != nil {
			receiver := typeName(function.Recv.List[0].Type)
			if firstMethod[receiver] == token.NoPos {
				firstMethod[receiver] = function.Pos()
			}
			if declared[receiver] > function.Pos() {
				problems = append(problems, fmt.Sprintf("%s: the method %s comes before its type %s", f.position(function), function.Name.Name, receiver))
			}
		}
	}
	for _, decl := range f.syntax.Decls {
		function, ok := decl.(*ast.FuncDecl)
		if !ok || function.Recv != nil || function.Type.Results == nil || !strings.HasPrefix(strings.ToLower(function.Name.Name), "new") {
			continue
		}
		result := typeName(function.Type.Results.List[0].Type)
		if declared[result] > function.Pos() {
			problems = append(problems, fmt.Sprintf("%s: %s comes before its type %s", f.position(function), function.Name.Name, result))
		}
		if method := firstMethod[result]; method != token.NoPos && method < function.Pos() {
			problems = append(problems, fmt.Sprintf("%s: %s comes after the methods of %s", f.position(function), function.Name.Name, result))
		}
	}
	return problems
}

// needlesslyExported looks at types, functions, variables and constants. Methods and
// fields are left out: an interface, or an encoder such as JSON, can need them
// without naming them. A type is needed as well when something exported mentions it.
func (s *gatewaySource) needlesslyExported(file *sourceFile) []string {
	mentioned := map[string]bool{}
	for _, other := range s.code(file.folder, false) {
		for _, decl := range other.syntax.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Name.IsExported() {
					addNames(mentioned, decl.Type)
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						if spec.Name.IsExported() {
							addNames(mentioned, spec.Type)
						}
					case *ast.ValueSpec:
						if spec.Names[0].IsExported() && spec.Type != nil {
							addNames(mentioned, spec.Type)
						}
					}
				}
			}
		}
	}
	var problems []string
	check := func(name *ast.Ident, isType bool) {
		if name.IsExported() && !s.used[file.folder+"."+name.Name] && !(isType && mentioned[name.Name]) {
			problems = append(problems, fmt.Sprintf("%s: %s is exported, and no other package uses it", file.position(name), name.Name))
		}
	}
	for _, decl := range file.syntax.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			if decl.Recv == nil {
				check(decl.Name, false)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					check(spec.Name, true)
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						check(name, false)
					}
				}
			}
		}
	}
	return problems
}

func (f *sourceFile) types() []*ast.TypeSpec {
	var types []*ast.TypeSpec
	for _, decl := range f.syntax.Decls {
		if general, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range general.Specs {
				if spec, ok := spec.(*ast.TypeSpec); ok {
					types = append(types, spec)
				}
			}
		}
	}
	return types
}

// declares reports whether the file has a type or a function of that name.
func (f *sourceFile) declares(name string) bool {
	return slices.ContainsFunc(f.types(), func(spec *ast.TypeSpec) bool { return spec.Name.Name == name }) ||
		slices.ContainsFunc(f.syntax.Decls, func(decl ast.Decl) bool {
			function, ok := decl.(*ast.FuncDecl)
			return ok && function.Recv == nil && function.Name.Name == name
		})
}

func (f *sourceFile) hasGuard(interfaceName, guarded string) bool {
	return slices.ContainsFunc(f.syntax.Decls, func(decl ast.Decl) bool {
		return slices.ContainsFunc(guardsOf(decl), func(spec *ast.ValueSpec) bool {
			conversion, ok := spec.Values[0].(*ast.CallExpr)
			return ok && typeName(spec.Type) == interfaceName && typeName(conversion.Fun) == guarded
		})
	})
}

// guardsOf returns the interface guards of a declaration: var _ I = (*T)(nil).
func guardsOf(decl ast.Decl) []*ast.ValueSpec {
	general, ok := decl.(*ast.GenDecl)
	if !ok || general.Tok != token.VAR {
		return nil
	}
	var guards []*ast.ValueSpec
	for _, spec := range general.Specs {
		if value := spec.(*ast.ValueSpec); value.Names[0].Name == "_" && value.Type != nil && len(value.Values) == 1 {
			guards = append(guards, value)
		}
	}
	return guards
}

// selectorText is "a.B" for the expression a.B, and "" for any other.
func selectorText(expression ast.Expr) string {
	if selector, ok := expression.(*ast.SelectorExpr); ok {
		if name, ok := selector.X.(*ast.Ident); ok {
			return name.Name + "." + selector.Sel.Name
		}
	}
	return ""
}

// typeName is T for T, *T, (*T), T[X] and pkg.T.
func typeName(expression ast.Expr) string {
	switch expression := expression.(type) {
	case *ast.Ident:
		return expression.Name
	case *ast.StarExpr:
		return typeName(expression.X)
	case *ast.ParenExpr:
		return typeName(expression.X)
	case *ast.IndexExpr:
		return typeName(expression.X)
	case *ast.SelectorExpr:
		return expression.Sel.Name
	}
	return ""
}

func addNames(names map[string]bool, node ast.Node) {
	ast.Inspect(node, func(node ast.Node) bool {
		if name, ok := node.(*ast.Ident); ok {
			names[name.Name] = true
		}
		return true
	})
}
