package servicepublic_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Isolation par construction : le code du niveau public (servicepublic et la
// couche commune levelsvc) n'importe aucun composant capable d'atteindre
// l'autre niveau, et ne nomme aucun identifiant ni littéral « secure ».
// Les commentaires ne sont pas concernés.
func TestPublicCodeHasNoReferenceToSecure(t *testing.T) {
	allowed := map[string]bool{
		"github.com/xmlvault/xmlvault/internal/audit":      true,
		"github.com/xmlvault/xmlvault/internal/domain":     true,
		"github.com/xmlvault/xmlvault/internal/gitbackend": true,
		"github.com/xmlvault/xmlvault/internal/ingest":     true,
		"github.com/xmlvault/xmlvault/internal/levelsvc":   true,
		"github.com/xmlvault/xmlvault/internal/rbac":       true,
		"github.com/xmlvault/xmlvault/internal/versions":   true,
	}
	for _, dir := range []string{".", "../levelsvc"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, en := range entries {
			name := en.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			n++
			path := filepath.Join(dir, name)
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range f.Imports {
				p, _ := strconv.Unquote(im.Path.Value)
				if strings.HasPrefix(p, "github.com/xmlvault/") && !allowed[p] {
					t.Errorf("%s importe %s", path, p)
				}
			}
			ast.Inspect(f, func(node ast.Node) bool {
				switch x := node.(type) {
				case *ast.Ident:
					if strings.Contains(strings.ToLower(x.Name), "secure") {
						t.Errorf("%s : identifiant %s", path, x.Name)
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING && strings.Contains(strings.ToLower(x.Value), "secure") {
						t.Errorf("%s : littéral %s", path, x.Value)
					}
				}
				return true
			})
		}
		if n == 0 {
			t.Fatalf("aucun fichier analysé dans %s", dir)
		}
	}
}
