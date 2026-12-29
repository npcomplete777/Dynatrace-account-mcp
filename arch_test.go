package dynatraceaccountmcp_test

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

const modulePrefix = "dynatrace-account-mcp/"

func isDomainPackage(pkg string) bool {
	switch pkg {
	case "internal/mcpfeatures", "internal/tools", "internal/toolsets", "cmd/server":
		return true
	}
	return strings.HasPrefix(pkg, "internal/tools/")
}

func TestArchitecturalFitnessInvariants(t *testing.T) {
	tier0 := []string{
		"internal/flight",
		"internal/flightrecorder",
		"internal/formatter",
		"internal/lru",
		"internal/resilience",
		"internal/toolname",
		"internal/version",
	}
	tier1 := []string{
		"internal/config",
		"internal/otel",
	}
	tier2 := []string{
		"internal/client",
		"internal/httpauth",
		"internal/safety",
	}

	fset := token.NewFileSet()
	var scanned int

	for _, root := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			scanned++
			relPkg := filepath.ToSlash(filepath.Dir(path))
			isInternal := strings.HasPrefix(relPkg, "internal/")

			file, perr := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if perr != nil {
				t.Fatalf("parse %s: %v", path, perr)
			}

			for _, imp := range file.Imports {
				impPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				pos := fset.Position(imp.Pos())
				if impPath == "log" {
					t.Errorf("%s:%d: forbidden import \"log\" (use structured \"log/slog\" or otel.Logger())",
						filepath.ToSlash(path), pos.Line)
				}
				if sub, ok := strings.CutPrefix(impPath, modulePrefix); ok {
					switch {
					case slices.Contains(tier0, relPkg):
						t.Errorf("%s:%d: Tier-0 foundation package %q must have zero internal imports, found %q",
							filepath.ToSlash(path), pos.Line, relPkg, sub)
					case slices.Contains(tier1, relPkg) && !slices.Contains(tier0, sub):
						t.Errorf("%s:%d: Tier-1 core package %q may only import Tier-0 packages, found %q",
							filepath.ToSlash(path), pos.Line, relPkg, sub)
					case slices.Contains(tier2, relPkg) && isDomainPackage(sub):
						t.Errorf("%s:%d: Tier-2 transport/safety package %q must never import domain package %q",
							filepath.ToSlash(path), pos.Line, relPkg, sub)
					}
				}
			}

			ast.Inspect(file, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CallExpr:
					if id, ok := node.Fun.(*ast.Ident); ok && (id.Name == "print" || id.Name == "println") {
						pos := fset.Position(id.Pos())
						t.Errorf("%s:%d: forbidden built-in %s() in production code",
							filepath.ToSlash(path), pos.Line, id.Name)
					}
				case *ast.SelectorExpr:
					pkgIdent, ok := node.X.(*ast.Ident)
					if !ok {
						return true
					}
					sel := node.Sel.Name
					pos := fset.Position(node.Pos())

					if isInternal && pkgIdent.Name == "fmt" &&
						(sel == "Print" || sel == "Printf" || sel == "Println") {
						t.Errorf("%s:%d: forbidden fmt.%s in internal/ (corrupts stdio JSON-RPC stdout framing)",
							filepath.ToSlash(path), pos.Line, sel)
					}

					if pkgIdent.Name == "http" {
						switch sel {
						case "DefaultClient", "Get", "Post", "PostForm", "Head":
							t.Errorf("%s:%d: forbidden http.%s in production code (use an explicit *http.Client with bounded Timeout/Transport)",
								filepath.ToSlash(path), pos.Line, sel)
						}
					}

					if isInternal && (pkgIdent.Name == "os" || pkgIdent.Name == "syscall") && sel == "Exit" {
						t.Errorf("%s:%d: forbidden %s.Exit in library package %q (return an error to caller instead)",
							filepath.ToSlash(path), pos.Line, pkgIdent.Name, relPkg)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	if scanned < 20 {
		t.Fatalf("expected to scan >= 20 production .go files, scanned only %d", scanned)
	}
}
