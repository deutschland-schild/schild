package gateway_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// internalTypesInPublicPackages are the exported declarations of public packages that show a type
// which a module of a third party cannot name, as "declaration -> type". Such a module can still
// hand the value on and read its fields. It cannot write a function that takes one, nor implement
// an interface with it. TEMPORARY: each line says how it goes, and none is added.
var internalTypesInPublicPackages = map[string]string{
	"feature/hot_path.HotPath -> internal/lib/clientip.Result":       "open: ClientOf returns a type of hot_path, or the type moves there",
	"feature/hot_path.InspectionFindings -> internal/lib/decide.Hit": "open: the type moves to hot_path, whose InspectionFindings is made of it",
}

// TestPublicPackagesShowNoInternalType: whoever may import a package has to be able to name the
// types it speaks of.
func TestPublicPackagesShowNoInternalType(t *testing.T) {
	packages := publicContracts()
	for pkg := range publicPackagesStillOpen {
		packages = append(packages, pkg)
	}
	found := map[string]bool{}
	for _, pkg := range typesOf(t, packages) {
		names := pkg.Scope()
		for _, name := range names.Names() {
			if object := names.Lookup(name); object.Exported() {
				shown := &shownTypes{declaration: relativeToGateway(pkg.Path()) + "." + name, found: found}
				shown.addObject(object)
			}
		}
	}
	for exposure := range found {
		if _, known := internalTypesInPublicPackages[exposure]; !known {
			t.Errorf("%s: a module of a third party cannot name this type", exposure)
		}
	}
	for exposure := range internalTypesInPublicPackages {
		if !found[exposure] {
			t.Errorf("%s is gone: take it out of internalTypesInPublicPackages", exposure)
		}
	}
}

// typesOf compiles the packages of this module, or takes them from the build cache, and returns
// their types.
func typesOf(t *testing.T, packages []string) []*types.Package {
	t.Helper()
	list := exec.CommandContext(t.Context(), "go", "list", "-export", "-deps", "-json=ImportPath,Export")
	for _, pkg := range packages {
		list.Args = append(list.Args, "./"+pkg)
	}
	list.Stderr = os.Stderr
	out, err := list.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	compiled := map[string]string{} // the file with the types of a package, by its import path
	for decoder := json.NewDecoder(bytes.NewReader(out)); ; {
		var pkg struct{ ImportPath, Export string }
		if err := decoder.Decode(&pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		compiled[pkg.ImportPath] = pkg.Export
	}
	from := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) {
		if compiled[path] == "" {
			return nil, fmt.Errorf("go list has not compiled %s", path)
		}
		return os.Open(compiled[path])
	})
	var loaded []*types.Package
	for _, pkg := range packages {
		one, err := from.Import(modulePrefix + pkg)
		if err != nil {
			t.Fatal(err)
		}
		loaded = append(loaded, one)
	}
	return loaded
}

func relativeToGateway(path string) string { return strings.TrimPrefix(path, modulePrefix) }

// shownTypes collects the internal types that one declaration shows.
type shownTypes struct {
	declaration string
	found       map[string]bool
}

func (s *shownTypes) addObject(object types.Object) {
	declared, isType := object.(*types.TypeName)
	if !isType {
		s.add(object.Type())
		return
	}
	if alias, ok := object.Type().(*types.Alias); ok {
		s.add(alias.Rhs())
		return
	}
	s.addTypeParams(declared.Type().(*types.Named).TypeParams())
	s.add(object.Type().Underlying())
	for method := range declared.Type().(*types.Named).Methods() {
		if method.Exported() {
			s.add(method.Type())
		}
	}
}

// add looks at what stands in the declaration itself. What a type of another package shows is
// told of that package.
func (s *shownTypes) add(shown types.Type) {
	switch shown := shown.(type) {
	case *types.Named:
		s.addName(shown.Obj())
		s.addAll(shown.TypeArgs())
	case *types.Alias:
		s.addName(shown.Obj())
		s.addAll(shown.TypeArgs())
	case *types.Pointer:
		s.add(shown.Elem())
	case *types.Slice:
		s.add(shown.Elem())
	case *types.Array:
		s.add(shown.Elem())
	case *types.Chan:
		s.add(shown.Elem())
	case *types.Map:
		s.add(shown.Key())
		s.add(shown.Elem())
	case *types.Signature:
		s.addTypeParams(shown.TypeParams())
		s.add(shown.Params())
		s.add(shown.Results())
	case *types.Tuple:
		for variable := range shown.Variables() {
			s.add(variable.Type())
		}
	case *types.Struct:
		for field := range shown.Fields() {
			if field.Exported() || field.Embedded() {
				s.add(field.Type())
			}
		}
	case *types.Interface:
		for method := range shown.ExplicitMethods() {
			s.add(method.Type())
		}
		for embedded := range shown.EmbeddedTypes() {
			s.add(embedded)
		}
	case *types.Union:
		for term := range shown.Terms() {
			s.add(term.Type())
		}
	}
}

func (s *shownTypes) addAll(arguments *types.TypeList) {
	for argument := range arguments.Types() {
		s.add(argument)
	}
}

func (s *shownTypes) addTypeParams(parameters *types.TypeParamList) {
	for parameter := range parameters.TypeParams() {
		s.add(parameter.Constraint())
	}
}

func (s *shownTypes) addName(name *types.TypeName) {
	if name.Pkg() == nil { // error, any
		return
	}
	pkg, ours := strings.CutPrefix(name.Pkg().Path(), modulePrefix)
	if ours && isNotPublic(pkg) {
		s.found[s.declaration+" -> "+pkg+"."+name.Name()] = true
	}
}
