package redirect

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Vishalmani-11/EndEye/internal/endpoint"
)

// TestRedirectParameterNamesParity proves that the redirect module and the
// endpoint lead classifier recognize exactly the same redirect parameter names.
// The module keeps its list in a switch, so the test reads the case literals
// from source rather than duplicating them.
func TestRedirectParameterNamesParity(t *testing.T) {
	moduleNames := redirectParameterNamesFromSource(t)
	moduleSet := make(map[string]struct{}, len(moduleNames))
	for _, name := range moduleNames {
		if !redirectParameter(name) {
			t.Errorf("source case %q is not recognized by redirectParameter", name)
		}
		moduleSet[normalizeParityName(name)] = struct{}{}
	}

	names := endpoint.RedirectParameterNames()
	if !sort.StringsAreSorted(names) {
		t.Fatalf("endpoint.RedirectParameterNames is not sorted: %v", names)
	}
	endpointSet := make(map[string]struct{}, len(names))
	for _, name := range names {
		endpointSet[name] = struct{}{}
	}

	for name := range moduleSet {
		if _, ok := endpointSet[name]; !ok {
			t.Errorf("redirect module recognizes %q but endpoint.RedirectParameterNames does not", name)
		}
	}
	for name := range endpointSet {
		if _, ok := moduleSet[name]; !ok {
			t.Errorf("endpoint.RedirectParameterNames contains %q but the redirect module does not", name)
		}
		if !redirectParameter(name) {
			t.Errorf("endpoint.RedirectParameterNames contains %q but redirectParameter rejects it", name)
		}
	}

	for _, name := range []string{"valid", "paid", "grid", "android", "video", "uuidv", "void", "redirects", "urlx"} {
		if redirectParameter(name) {
			t.Errorf("redirectParameter unexpectedly recognizes %q", name)
		}
		if _, ok := endpointSet[name]; ok {
			t.Errorf("endpoint.RedirectParameterNames unexpectedly contains %q", name)
		}
	}
}

func redirectParameterNamesFromSource(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "redirect.go", nil, 0)
	if err != nil {
		t.Fatalf("parse redirect.go: %v", err)
	}
	var names []string
	found := false
	ast.Inspect(file, func(node ast.Node) bool {
		fn, ok := node.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "redirectParameter" {
			return true
		}
		found = true
		ast.Inspect(fn.Body, func(inner ast.Node) bool {
			clause, ok := inner.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, expr := range clause.List {
				lit, ok := expr.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					continue
				}
				names = append(names, value)
			}
			return true
		})
		return false
	})
	if !found {
		t.Fatal("redirectParameter function not found in redirect.go")
	}
	if len(names) == 0 {
		t.Fatal("no redirect parameter names found in redirectParameter")
	}
	return names
}

func normalizeParityName(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	return normalized
}
