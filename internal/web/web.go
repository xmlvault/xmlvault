// Package web sert l'interface web unique : une page HTML, un script et une
// feuille de style embarqués, sans dépendance externe ni code en ligne (la
// CSP de l'API interdit tout script ou style en ligne). L'interface ne
// contient aucun éditeur XML : elle gère les commits et les versions.
package web

import (
	"embed"
	"net/http"
)

//go:embed static
var static embed.FS

var files = map[string]struct{ name, ctype string }{
	"/":        {"static/index.html", "text/html; charset=utf-8"},
	"/app.js":  {"static/app.js", "text/javascript; charset=utf-8"},
	"/app.css": {"static/app.css", "text/css; charset=utf-8"},
}

// Handler sert les fichiers de l'interface ; tout autre chemin : 404.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := files[r.URL.Path]
		if !ok || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.NotFound(w, r)
			return
		}
		b, err := static.ReadFile(f.name)
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", f.ctype)
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(b)
	})
}
