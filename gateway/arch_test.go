package gateway_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const internalPrefix = "github.com/deutschland-schild/schild/gateway/internal/"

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

var legacyManagementFeatureImports = map[string]bool{
	"internal/management/agentapi/blocks.go":              true,
	"internal/management/dashboard/accesslock.go":         true,
	"internal/management/dashboard/behaviour.go":          true,
	"internal/management/dashboard/behaviour_limits.go":   true,
	"internal/management/dashboard/behaviour_release.go":  true,
	"internal/management/dashboard/behaviour_settings.go": true,
	"internal/management/dashboard/blocks.go":             true,
	"internal/management/dashboard/distributed.go":        true,
	"internal/management/dashboard/events.go":             true,
	"internal/management/dashboard/humancheck.go":         true,
	"internal/management/dashboard/incidents.go":          true,
	"internal/management/dashboard/server.go":             true,
	"internal/management/dashboard/unblock.go":            true,
	"internal/management/dashboard/website_alerts.go":     true,
	"internal/management/integrationapi/controls.go":      true,
}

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
			target := strings.TrimPrefix(importPath, internalPrefix)

			// Rule 1: internal/verdict must have zero internal dependencies.
			if pkgRel == "internal/verdict" {
				t.Errorf("%s: internal/verdict must not import internal/%s", path, target)
			}

			// Rule 2: internal/feature/<A> must not import internal/app or another internal/feature/<B>.
			if strings.HasPrefix(pkgRel, "internal/feature/") {
				ownFeature := strings.Split(strings.TrimPrefix(pkgRel, "internal/feature/"), "/")[0]
				if target == "app" || strings.HasPrefix(target, "app/") {
					t.Errorf("%s: feature/%s must not import internal/%s", path, ownFeature, target)
				}
				if strings.HasPrefix(target, "feature/") {
					otherFeature := strings.Split(strings.TrimPrefix(target, "feature/"), "/")[0]
					if otherFeature != ownFeature {
						t.Errorf("%s: feature/%s must not import feature/%s", path, ownFeature, otherFeature)
					}
				}
			}

			// Rule 3: internal/hotpath/* must never import SQLite store or management/*.
			if strings.HasPrefix(pkgRel, "internal/hotpath/") {
				if target == "store" || target == "platform/store" || strings.HasPrefix(target, "management/") || target == "management" {
					t.Errorf("%s: hotpath package must not import internal/%s", path, target)
				}
			}

			// Rule 4: internal/management/* must not import internal/feature/*.
			// legacyManagementFeatureImports freezes pre-existing files during the
			// incremental migration to feature-owned Routes() mounts.
			if strings.HasPrefix(pkgRel, "internal/management/") || pkgRel == "internal/management" {
				if strings.HasPrefix(target, "feature/") && !legacyManagementFeatureImports[filepath.ToSlash(path)] {
					t.Errorf("%s: management package must not import internal/%s", path, target)
				}
			}
		}
	})
}

// TestNoInitInFeaturesOrApp enforces explicit wiring instead of hidden init()
// registration magic in internal/app, internal/feature/*, and internal/verdict.
func TestNoInitInFeaturesOrApp(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		if pkgRel != "internal/app" && !strings.HasPrefix(pkgRel, "internal/feature/") && pkgRel != "internal/verdict" {
			return
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == "init" {
				t.Errorf("%s: init() is forbidden in %s; wire components explicitly in app.New", path, pkgRel)
			}
		}
	})
}

// TestNoFmtPrintInFeaturesOrGate enforces structured slog logging instead of
// fmt.Print* on the hot path and in feature packages.
func TestNoFmtPrintInFeaturesOrGate(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		if pkgRel != "internal/gate" && pkgRel != "internal/verdict" && !strings.HasPrefix(pkgRel, "internal/feature/") {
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

// TestNoTimeSleepOnHotPath forbids blocking time.Sleep calls in feature and
// verdict packages.
func TestNoTimeSleepOnHotPath(t *testing.T) {
	walkNonTestGoFiles(t, "internal", func(path, pkgRel string, file *ast.File) {
		if pkgRel != "internal/verdict" && !strings.HasPrefix(pkgRel, "internal/feature/") {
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
