package gateway_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const internalPrefix = "github.com/deutschland-schild/schild/gateway/internal/"

// TestArchitectureImportBoundaries enforces the package dependency boundaries
// introduced by the gateway/internal refactoring so import cycles and hot-path
// leaks are caught automatically at test time.
func TestArchitectureImportBoundaries(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir("internal", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		pkgRel := filepath.ToSlash(filepath.Dir(path)) // e.g. "internal/verdict" or "internal/feature/crawlers"
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}

		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !strings.HasPrefix(importPath, internalPrefix) {
				continue
			}
			target := strings.TrimPrefix(importPath, internalPrefix) // e.g. "store", "feature/accesslock"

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
			if strings.HasPrefix(pkgRel, "internal/management/") || pkgRel == "internal/management" {
				if strings.HasPrefix(target, "feature/") {
					t.Errorf("%s: management package must not import internal/%s", path, target)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal: %v", err)
	}
}
