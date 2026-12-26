package gateway_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type funcMetric struct {
	File       string
	Name       string
	Line       int
	Lines      int
	Complexity int
	Params     int
}

type fileMetric struct {
	File  string
	Lines int
}

type pkgCoupling struct {
	Pkg            string
	InternalFanOut int
}

type qualitySnapshot struct {
	Files          []fileMetric
	Funcs          []funcMetric
	Coupling       []pkgCoupling
	HighComplexity int // cyclomatic complexity > 25
	LargeFiles     int // > 700 lines
	LargeFuncs     int // > 150 lines
	TotalLOC       int
	TotalFuncs     int
}

func collectQualitySnapshot(t *testing.T) qualitySnapshot {
	t.Helper()
	fset := token.NewFileSet()
	pkgImports := map[string]map[string]bool{}
	var snap qualitySnapshot

	inspect := func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}
		slashed := filepath.ToSlash(path)
		pkgRel := filepath.ToSlash(filepath.Dir(path))
		if pkgImports[pkgRel] == nil {
			pkgImports[pkgRel] = map[string]bool{}
		}
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err == nil && strings.HasPrefix(p, modulePrefix) {
				pkgImports[pkgRel][strings.TrimPrefix(p, modulePrefix)] = true
			}
		}

		tf := fset.File(file.Pos())
		lines := tf.LineCount()
		snap.TotalLOC += lines
		snap.Files = append(snap.Files, fileMetric{File: slashed, Lines: lines})
		if lines > 700 {
			snap.LargeFiles++
		}

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			snap.TotalFuncs++
			start := fset.Position(fn.Pos()).Line
			end := fset.Position(fn.End()).Line
			fnLines := end - start + 1
			cc := cyclomaticComplexity(fn.Body)
			params := countParams(fn.Type.Params)
			name := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				name = recvTypeName(fn.Recv.List[0].Type) + "." + name
			}
			snap.Funcs = append(snap.Funcs, funcMetric{
				File:       slashed,
				Name:       name,
				Line:       start,
				Lines:      fnLines,
				Complexity: cc,
				Params:     params,
			})
			if cc > 25 {
				snap.HighComplexity++
			}
			if fnLines > 150 {
				snap.LargeFuncs++
			}
		}
		return nil
	}
	for _, root := range codeFolders {
		if err := filepath.WalkDir(root, inspect); err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	for pkg, imps := range pkgImports {
		snap.Coupling = append(snap.Coupling, pkgCoupling{Pkg: pkg, InternalFanOut: len(imps)})
	}
	sort.Slice(snap.Files, func(i, j int) bool { return snap.Files[i].Lines > snap.Files[j].Lines })
	sort.Slice(snap.Funcs, func(i, j int) bool { return snap.Funcs[i].Complexity > snap.Funcs[j].Complexity })
	sort.Slice(snap.Coupling, func(i, j int) bool { return snap.Coupling[i].InternalFanOut > snap.Coupling[j].InternalFanOut })
	return snap
}

func cyclomaticComplexity(body *ast.BlockStmt) int {
	cc := 1
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			cc++
		case *ast.CaseClause:
			if x.List != nil {
				cc++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				cc++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				cc++
			}
		}
		return true
	})
	return cc
}

func countParams(fl *ast.FieldList) int {
	if fl == nil {
		return 0
	}
	n := 0
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			n++
		} else {
			n += len(f.Names)
		}
	}
	return n
}

func recvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return recvTypeName(t.X)
	case *ast.Ident:
		return t.Name
	default:
		return ""
	}
}

// TestCodeQualityReport prints a PHP-Mess-Detector-style scorecard for
// the codeFolders (run with `go test -v -run TestCodeQualityReport .`).
func TestCodeQualityReport(t *testing.T) {
	snap := collectQualitySnapshot(t)
	var b strings.Builder
	fmt.Fprintf(&b, "\n=== Gateway Code Quality Scorecard (core/, feature/, internal/) ===\n")
	fmt.Fprintf(&b, "Production files: %d | Functions: %d | Total LOC: %d\n", len(snap.Files), snap.TotalFuncs, snap.TotalLOC)
	fmt.Fprintf(&b, "Hotspots: LargeFiles(>700 LOC)=%d | LargeFuncs(>150 LOC)=%d | HighComplexity(CC>25)=%d\n",
		snap.LargeFiles, snap.LargeFuncs, snap.HighComplexity)

	fmt.Fprintf(&b, "\nTop 8 Largest Files:\n")
	for i := 0; i < min(8, len(snap.Files)); i++ {
		fmt.Fprintf(&b, "  %4d LOC  %s\n", snap.Files[i].Lines, snap.Files[i].File)
	}

	fmt.Fprintf(&b, "\nTop 8 Highest Cyclomatic Complexity:\n")
	for i := 0; i < min(8, len(snap.Funcs)); i++ {
		f := snap.Funcs[i]
		fmt.Fprintf(&b, "  CC=%3d  (%3d LOC)  %s:%d %s\n", f.Complexity, f.Lines, f.File, f.Line, f.Name)
	}

	fmt.Fprintf(&b, "\nTop 8 Highest Internal Package Fan-Out:\n")
	for i := 0; i < min(8, len(snap.Coupling)); i++ {
		c := snap.Coupling[i]
		fmt.Fprintf(&b, "  %2d imports  %s\n", c.InternalFanOut, c.Pkg)
	}
	t.Log(b.String())
}

// TestCodeQualityRatchet prevents code-quality regressions (new god files,
// overly complex functions, or bloated contracts between modules). Lower these
// budgets as legacy hotspots are refactored.
func TestCodeQualityRatchet(t *testing.T) {
	snap := collectQualitySnapshot(t)

	// Strict budgets for newly designed foundation packages.
	for _, f := range snap.Funcs {
		if strings.HasPrefix(f.File, contractsPackage+"/") {
			if f.Complexity > 15 {
				t.Errorf("%s:%d %s: complexity %d exceeds the strict limit 15", f.File, f.Line, f.Name, f.Complexity)
			}
			if f.Lines > 80 {
				t.Errorf("%s:%d %s: length %d LOC exceeds the strict limit 80", f.File, f.Line, f.Name, f.Lines)
			}
		}
	}

	// Global ratchet budgets (tightened after Wave 1: AP-1..AP-4, then after
	// the integrated Wave 2 refactor branches: AP-5..AP-9, AP-11..AP-13, then
	// after the integrated Wave 3 refactor branches: AP-10, AP-14, then after
	// the integrated Wave 5 refactor branches: AP-15..AP-28, then after the
	// integrated Wave 6 refactor branches: AP-29..AP-32, AP-34, then after the
	// integrated Wave 7 refactor branches: AP-33, AP-35..AP-41, then after the
	// integrated Wave 8 refactor branches: AP-42..AP-46, then after the
	// integrated Wave 9 refactor branches: AP-47b, AP-48..AP-50, AP-52, then
	// after the integrated Wave 10 refactor branches: AP-51, AP-53, AP-55,
	// AP-56, then after the integrated Wave 11 final refactor branches:
	// AP-54, AP-57, AP-58, AP-59, AP-60, AP-61 — all three budgets at zero).
	const (
		maxLargeFiles     = 0
		maxLargeFuncs     = 0
		maxHighComplexity = 0
	)
	if snap.LargeFiles > maxLargeFiles {
		t.Errorf("large files (>700 LOC): got %d, ratchet max %d", snap.LargeFiles, maxLargeFiles)
	}
	if snap.LargeFuncs > maxLargeFuncs {
		t.Errorf("large functions (>150 LOC): got %d, ratchet max %d", snap.LargeFuncs, maxLargeFuncs)
	}
	if snap.HighComplexity > maxHighComplexity {
		t.Errorf("high-complexity functions (CC>25): got %d, ratchet max %d", snap.HighComplexity, maxHighComplexity)
	}
}
