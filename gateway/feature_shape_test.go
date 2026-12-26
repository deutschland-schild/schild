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
	"waf_crowdsec",
}

// exportsMoreThanNeeded are packages that moved into a feature together with exported
// names nobody else uses. All other rules hold for them.
//
// TEMPORARY: a package leaves the list when those names are private. The test fails for
// one that has none left and is still listed, so the list only shrinks.
var exportsMoreThanNeeded = []string{
	"feature/hot_path/impl/admission/memlimit",
	"feature/hot_path/impl/request_path",
	"feature/servercheck/host_agent",
	"feature/servercheck/host_check",
	"feature/servercheck/host_cli",
	"feature/servercheck/host_setup",
}

// stillNamedImpl are the features whose code lies in a folder impl and not in internal, each with
// the reason. Go refuses an import of internal from outside the feature, in a test as well: so a
// feature is renamed when nothing outside imports its code any more.
//
// TEMPORARY: a feature leaves the list when its folder is renamed (RFC-0153, "Modules of third
// parties"). TestCodeOfAFeatureIsInternal fails for one that is renamed and still listed, and for
// an impl that is not listed, so the list only shrinks.
var stillNamedImpl = map[string]string{
	"accesslock":        "renamed next, when tests outside use a test package of the feature",
	"agentapi":          "renamed next, when tests outside use a test package of the feature",
	"allowlist":         "renamed next, when tests outside use a test package of the feature",
	"audit_log":         "storage/store imports audit_log_tables, until the tables lie with their owners (RFC-0174)",
	"behaviour":         "storage/store imports behaviour_tables, until the tables lie with their owners (RFC-0174)",
	"blocked_addresses": "renamed next, when tests outside use a test package of the feature",
	"bots":              "renamed next, when tests outside use a test package of the feature",
	"certificates":      "renamed next, when tests outside use a test package of the feature",
	"cluster":           "renamed next, when tests outside use a test package of the feature",
	"crawlers":          "renamed next, when tests outside use a test package of the feature",
	"dashboard":         "storage/store imports dashboard_tables, until the tables lie with their owners (RFC-0174)",
	"dynamic_routes":    "renamed next, when tests outside use a test package of the feature",
	"events":            "storage/store imports events_tables, until the tables lie with their owners (RFC-0174)",
	"export":            "renamed next, when tests outside use a test package of the feature",
	"geo":               "renamed next, when tests outside use a test package of the feature",
	"hot_path":          "renamed next, when tests outside use a test package of the feature",
	"humancheck":        "renamed next, when tests outside use a test package of the feature",
	"integrationapi":    "renamed next, when tests outside use a test package of the feature",
	"jobs":              "renamed next, when tests outside use a test package of the feature",
	"metrics":           "renamed next, when tests outside use a test package of the feature",
	"monitoring":        "renamed next, when tests outside use a test package of the feature",
	"preflight":         "cmd/schild makes the checks of preflight before Caddy starts",
	"released_clients":  "renamed next, when tests outside use a test package of the feature",
	"servercheck":       "renamed next, when tests outside use a test package of the feature",
	"setup_wizard":      "renamed next, when tests outside use a test package of the feature",
	"status_command":    "renamed next, when tests outside use a test package of the feature",
	"storage":           "renamed next, when tests outside use a test package of the feature",
	"waf":               "storage/store imports waf_tables, until the tables lie with their owners (RFC-0174)",
}

// codeFolder is the folder below feature/<name> that holds its code.
func codeFolder(feature string) string {
	if stillNamedImpl[feature] != "" {
		return "impl"
	}
	return "internal"
}

// otherCaddyModules are types a feature registers besides its factory, because Caddy
// itself loads them.
var otherCaddyModules = map[string]string{
	"cluster": "ClusterStorage", // caddy.storage.schild_cluster, the certificates of a group
}

// commandsOnly are features without a part in the running gateway: caddymodule registers
// their commands, and there is no service.
var commandsOnly = []string{
	"preflight",
	"setup_wizard",
	"status_command",
}

// TestFeatureShape: go test -run TestFeatureShape -v . also says what each feature of
// the list still lacks.
func TestFeatureShape(t *testing.T) {
	source := parseGateway(t)
	var names []string
	for _, folder := range featureFolders(t) {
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

// TestCodeOfAFeatureIsInternal: the code of a feature lies in internal, or in impl while the
// feature is on the list stillNamedImpl, and never in both.
func TestCodeOfAFeatureIsInternal(t *testing.T) {
	var names []string
	for _, folder := range featureFolders(t) {
		name := filepath.Base(folder)
		names = append(names, name)
		if slices.Contains(notYetModules, "feature/"+name) {
			continue
		}
		want, other := codeFolder(name), "impl"
		if want == "impl" {
			other = "internal"
		}
		if files, _ := filepath.Glob(filepath.Join(folder, want, "*.go")); len(files) == 0 {
			t.Errorf("%s: there is no code in %s: is stillNamedImpl right?", folder, want)
		}
		if _, err := os.Stat(filepath.Join(folder, other)); err == nil {
			t.Errorf("%s has a folder %s, and its code belongs into %s (CODING_GUIDELINES.md, section 8)", folder, other, want)
		}
	}
	for name := range stillNamedImpl {
		if !slices.Contains(names, name) {
			t.Errorf("stillNamedImpl names %s, and there is no such feature", name)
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
		feature := strings.HasPrefix(file.folder, "feature/")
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
				if name := selectorText(node); (name == "caddy.NewUsagePool" || name == "caddy.UsagePool") && file.folder != "core/state_pool" && file.folder != "caddyplugin" {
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

// askedOfAnyModule are the interfaces of core/modules, each with why it is no
// matter of a single feature. An interface that only one feature can fulfil lies in
// feature/<name>, also when the core or the gate asks it.
var askedOfAnyModule = map[string]string{
	"SchildServiceFactory":      "every module is one",
	"SchildService":             "every module builds one",
	"ChangesCaddyConfig":        "any module may have a part in the config of Caddy",
	"ChecksCaddyConfig":         "any module may refuse a config of Caddy",
	"ChecksChangedSettings":     "any module may let people change its settings while the gateway runs, today only behaviour does",
	"ChecksOwnListener":         "any module may refuse the listener it would open, today only dashboard does",
	"ChecksUnknownSites":        "any module may refuse a config with sites schild does not know, today only accesslock does",
	"ConnectsToOthers":          "any module may call others",
	"EndsCalls":                 "every module with a server of its own",
	"HasStartOnlySettings":      "any module may have settings that need a restart, today only cluster does",
	"HasWebsiteSettings":        "crawlers and humancheck",
	"LeavesTraffic":             "any module may keep the gateway up for others before it stops, today only cluster does",
	"LoadsSiteBlocks":           "belongs to ProvidesSiteBlocks",
	"LoadsStoredState":          "any module may have stored something",
	"PausesChangesDuringReload": "any module may have changes that a reload must not meet, today only accesslock does",
	"ProvidesOwnListener":       "every module with a listener of its own",
	"ProvidesSiteBlocks":        "any module may add websites, today only dynamic_routes does",
	"RecordsAppliedConfig":      "any module may note which config runs, today only audit_log does",
	"ReloadsOnSignal":           "any module may read files of the operator, today only waf does",
	"RunningCaddyfile":          "the core fulfils it",
	"TakesRequests":             "the core puts it in force after a reload and asks it for /readyz, whatever the requests meet there",
	"ComesIntoForce":            "behaviour and monitoring",
}

// TestCoreHoldsOnlyItsOwnContracts: core/modules has what the core asks any
// module, or gives them. A type that only features use, or an interface that only one
// feature can fulfil, lies in feature/<name> of the one that offers it.
func TestCoreHoldsOnlyItsOwnContracts(t *testing.T) {
	const contracts = "core/modules"
	source := parseGateway(t)
	uses := map[string][]string{} // of each type, the other ones it is made of
	named := map[string]bool{}    // by a feature
	var interfaces []string
	for _, file := range source.files {
		if file.isTest || !strings.HasPrefix(file.folder, "feature/") {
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
		if file.isTest || file.folder == contracts || strings.HasPrefix(file.folder, "feature/") || strings.HasPrefix(file.folder, "internal/apptest") {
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
	for _, name := range slices.Sorted(maps.Keys(uses)) {
		if ast.IsExported(name) && !needed[name] {
			t.Errorf("modules.%s is used by features only: move it to feature/<name> of the one that offers it (CODING_GUIDELINES.md, section 8)", name)
		}
	}
}

// TestCoreImportsNoFeature: the core asks modules only what any module could answer
// (core/modules). What only one feature can do, that feature does itself.
func TestCoreImportsNoFeature(t *testing.T) {
	seen := false
	for _, file := range parseGateway(t).files {
		if file.isTest || file.folder != "internal/core" && !strings.HasPrefix(file.folder, "internal/core/") && !strings.HasPrefix(file.folder, "core/") {
			continue
		}
		seen = true
		for _, spec := range file.syntax.Imports {
			if feature, ok := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix+"feature/"); ok {
				t.Errorf("%s: the core imports the feature %s (CODING_GUIDELINES.md, section 8)", file.position(spec), feature)
			}
		}
	}
	if !seen {
		t.Fatal("no code in internal/core: the test does not see it any more")
	}
}

// lookups are the methods of modules.BuiltModules.
var lookups = []string{"FindRequired", "FindOrAbsent", "FindAll"}

// TestModulesAreLookedUpOnlyAtTheStart: a service finds the other modules in Connect and
// keeps them in fields, so that no request and no call searches for one. The core does it
// where it makes the modules, and the app module schild where it hands the running gateway to
// the other Caddy modules of a config, once for each config.
func TestModulesAreLookedUpOnlyAtTheStart(t *testing.T) {
	for _, file := range parseGateway(t).files {
		if file.isTest || file.path == "core/modules/find.go" || file.path == "internal/core/modules.go" || file.path == "caddyplugin/state.go" {
			continue
		}
		for _, declaration := range file.syntax.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Recv != nil && function.Name.Name == "Connect" {
				continue
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					if name := selector.Sel.Name; slices.Contains(lookups, name) {
						t.Errorf("%s: %s outside of Connect (CODING_GUIDELINES.md, section 8)", file.position(node), name)
					}
				}
				return true
			})
		}
	}
}

// contractsNamedIn are the names of core/modules in file.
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
// every package of codeFolders.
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
		if root, _, _ := strings.Cut(file.folder, "/"); slices.Contains(codeFolders, root) && !file.isTest {
			packages[file.folder] = true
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
	for _, root := range slices.Concat(codeFolders, []string{"caddyplugin", "cmd"}) {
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

// importedFolders are the packages of the gateway that the file imports, by the name they have in it.
func (f *sourceFile) importedFolders() map[string]string {
	imported := map[string]string{}
	for _, spec := range f.syntax.Imports {
		folder, ours := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), modulePrefix)
		if !ours || folder == f.folder {
			continue
		}
		name := filepath.Base(folder)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imported[name] = folder
	}
	return imported
}

func (s *gatewaySource) addUsedNames(file *sourceFile) {
	imported := file.importedFolders()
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
	folder := "feature/" + name
	var problems []string
	for _, part := range []string{folder, folder + "/" + codeFolder(name), folder + "/caddymodule"} {
		if len(s.code(part, false)) == 0 {
			problems = append(problems, "there is no package "+part)
		}
	}
	problems = append(problems, s.packageCommentProblems(name, folder)...)
	problems = append(problems, s.hostFileProblems(name, folder)...)
	problems = append(problems, s.calledFromHotPathProblems(name, folder)...)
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
	if code := codeFolder(name); len(commented(folder+"/"+code)) > 0 {
		problems = append(problems, code+" has a package comment, it belongs into the doc.go of the feature")
	}
	return problems
}

// fileOfHost is the name of a host in internal/for_<host>.go where the folder of the host has another
// name. Any other feature is its own host.
var fileOfHost = map[string]string{
	"agentapi":       "agent_api",
	"dashboard":      "dashboard_api",
	"integrationapi": "integration_api",
}

// aboutCaddyConfig are the interfaces of core/modules about the config of Caddy, which is
// a host of its own (internal/for_caddy_config.go). The others there are the life of a module, or one
// question to it, and have no file.
var aboutCaddyConfig = []string{"ChangesCaddyConfig", "ChecksCaddyConfig", "ChecksUnknownSites", "LoadsSiteBlocks", "ProvidesSiteBlocks"}

// hostFileProblems: the guards of the service and of the factory are the list of what a module
// does for others, and what it does for one host lies in one file, internal/for_<host>.go. So the file
// is there exactly when a guard names an interface of that host. for_ is the name of a file only,
// never of a folder (RFC-0174, 3.5).
func (s *gatewaySource) hostFileProblems(name, folder string) []string {
	code := codeFolder(name)
	var problems []string
	guarded := map[string]string{} // by host, an interface of it
	for _, guard := range s.guardsOfModule(folder) {
		if host := hostOf(name, guard); host != "" {
			guarded[host] = guard.String()
		}
	}
	files := map[string]bool{}
	for _, file := range s.files {
		if file.folder != folder && !strings.HasPrefix(file.folder, folder+"/") {
			continue
		}
		if slices.ContainsFunc(strings.Split(file.folder, "/"), func(part string) bool { return strings.HasPrefix(part, "for_") }) {
			problems = append(problems, fmt.Sprintf("%s: for_ is the name of a file, never of a folder: put it into %s/for_<host>.go", file.path, code))
		}
		host, ok := strings.CutPrefix(strings.TrimSuffix(filepath.Base(file.path), ".go"), "for_")
		if !ok || file.isTest {
			continue
		}
		if file.folder != folder+"/"+code {
			problems = append(problems, fmt.Sprintf("%s: a file for_<host>.go lies in %s, and a package below it is named after what it holds", file.path, code))
			continue
		}
		files[host] = true
		if guarded[host] == "" {
			problems = append(problems, fmt.Sprintf("%s: no guard of the service or the factory names an interface of this host", file.path))
		}
	}
	for _, host := range slices.Sorted(maps.Keys(guarded)) {
		if !files[host] {
			problems = append(problems, fmt.Sprintf("a guard names %s, and there is no %s/for_%s.go", guarded[host], code, host))
		}
	}
	return problems
}

// hostOf is the <host> of internal/for_<host>.go for a guard of the feature name, "" for an interface
// that needs no such file: one of the feature itself, and most of the core.
func hostOf(name string, guard moduleGuard) string {
	if guard.folder == "core/modules" && slices.Contains(aboutCaddyConfig, guard.name) {
		return "caddy_config"
	}
	host := featureOf(guard.folder)
	if host == name {
		return ""
	}
	if file := fileOfHost[host]; file != "" {
		return file
	}
	return host
}

// moduleGuard is one interface that the service or the factory of a feature is made for.
type moduleGuard struct {
	folder, name string // of the interface
	onFactory    bool
}

func (g moduleGuard) String() string { return filepath.Base(g.folder) + "." + g.name }

// guardsOfModule are the guards of <Name>Service and <Name>ServiceFactory that name an interface of
// the gateway. Those of Caddy, and those of the types behind a service, are left out.
func (s *gatewaySource) guardsOfModule(folder string) []moduleGuard {
	var guards []moduleGuard
	for _, file := range slices.Concat(s.code(folder+"/"+codeFolder(filepath.Base(folder)), false), s.code(folder+"/caddymodule", false)) {
		imported := file.importedFolders()
		for _, decl := range file.syntax.Decls {
			for _, spec := range guardsOf(decl) {
				conversion, ok := spec.Values[0].(*ast.CallExpr)
				if !ok {
					continue
				}
				guarded := typeName(conversion.Fun)
				onFactory := strings.HasSuffix(guarded, "ServiceFactory")
				if !onFactory && !strings.HasSuffix(guarded, "Service") {
					continue
				}
				from, name, _ := strings.Cut(selectorText(spec.Type), ".")
				if imported[from] != "" {
					guards = append(guards, moduleGuard{folder: imported[from], name: name, onFactory: onFactory})
				}
			}
		}
	}
	return guards
}

// foundButNotAsked are features that the hot path finds in Connect, and calls nothing of while a
// request runs: of metrics it takes the counters once.
var foundButNotAsked = []string{"metrics"}

// calledFromHotPathProblems: called_from_hot_path.go says what runs of a feature with a request. So
// it is there exactly when the hot path asks the feature, and the service has a guard for it.
func (s *gatewaySource) calledFromHotPathProblems(name, folder string) []string {
	asked := s.hotPathFinds(folder) && !slices.Contains(foundButNotAsked, name)
	exists := slices.ContainsFunc(s.code(folder, false), func(file *sourceFile) bool {
		return filepath.Base(file.path) == "called_from_hot_path.go"
	})
	switch {
	case asked && !exists:
		return []string{"the hot path asks the feature, and there is no called_from_hot_path.go"}
	case !asked && exists:
		return []string{"there is a called_from_hot_path.go, and the hot path does not ask the feature"}
	case asked && !slices.Contains(s.guardsOfModule(folder), moduleGuard{folder: folder, name: "CalledFromHotPath"}):
		return []string{"the hot path asks the feature, and the service has no guard for CalledFromHotPath"}
	}
	return nil
}

// hotPathFinds reports whether the hot path looks for the module of another feature. It does so
// with a type of the top package of that feature, or with its value for "not there".
func (s *gatewaySource) hotPathFinds(folder string) (found bool) {
	const hotPath = "feature/hot_path"
	if folder == hotPath {
		return false
	}
	for _, file := range s.code(hotPath, true) {
		imported := file.importedFolders()
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			lookup := call.Fun
			if typed, ok := lookup.(*ast.IndexExpr); ok {
				lookup = typed.X
			}
			if selector, ok := lookup.(*ast.SelectorExpr); !ok || !slices.Contains(lookups, selector.Sel.Name) {
				return true
			}
			ast.Inspect(call, func(node ast.Node) bool {
				if name, ok := node.(*ast.Ident); ok {
					found = found || imported[name.Name] == folder
				}
				return true
			})
			return true
		})
	}
	return found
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
	code := codeFolder(name)
	var registered []string
	var id, factoryGuard bool
	built := map[string]bool{} // what Build calls of code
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
						if selector, ok := inner.(*ast.SelectorExpr); ok && typeName(selector.X) == code {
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
		problems = append(problems, "Build does not call "+code+".New"+service)
	}
	for _, file := range s.code(folder+"/caddymodule", false) {
		factoryGuard = factoryGuard || file.hasGuard("SchildServiceFactory", registered[0])
	}
	if !factoryGuard {
		problems = append(problems, fmt.Sprintf("no guard: var _ modules.SchildServiceFactory = (*%s)(nil)", registered[0]))
	}
	var hasType, hasConstructor, serviceGuard bool
	for _, file := range s.code(folder+"/"+code, false) {
		hasType = hasType || file.declares(service)
		hasConstructor = hasConstructor || file.declares("New"+service)
		serviceGuard = serviceGuard || file.hasGuard("SchildService", service)
	}
	if !hasType || !hasConstructor {
		problems = append(problems, fmt.Sprintf("%s has no type %s with a New%s", code, service, service))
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
