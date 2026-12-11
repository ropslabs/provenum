package api

import (
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// uiCSP is the Content-Security-Policy of the web UI: its own scripts,
// styles and API only; no inline code, no frames, no other origins.
const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// noUI is the answer on UI paths of a server built without the web UI.
const noUI = "this provenum binary was built without the web UI (build it with make build, which runs make web); " +
	"the API is under /api/v1"

// uiHandler serves the web UI's files from ui: a file that exists as
// itself, the hashed build files under /assets/ for a year, and every other
// path as index.html, where the app's router takes over. Without ui (nil, or
// no index.html) it answers 404 with noUI.
func uiHandler(ui fs.FS) http.Handler {
	if ui != nil {
		if _, err := fs.Stat(ui, "index.html"); err != nil {
			ui = nil
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if ui == nil {
			writeError(w, http.StatusNotFound, noUI)
			return
		}
		w.Header().Set("Content-Security-Policy", uiCSP)
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" && name != "index.html" {
			fi, err := fs.Stat(ui, name)
			switch {
			case err == nil && !fi.IsDir():
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				//nolint:gosec // G703: name is a cleaned path inside the embedded fs.FS, which rejects ".." itself
				http.ServeFileFS(w, r, ui, name)
				return
			case strings.HasPrefix(name, "assets/"), err != nil && !errors.Is(err, fs.ErrNotExist):
				writeError(w, http.StatusNotFound, "not found")
				return
			}
		}
		// index.html is never cached: it names the current build's files.
		http.ServeFileFS(w, r, ui, "index.html")
	})
}
