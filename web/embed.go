// Package web embeds the built web UI: web/dist, built by `make web`
// (Vite, docs/adr/0003-frontend-react.md). Without a build, dist holds
// only .keep and the server runs without the UI and says so.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// UI returns the built web UI, or nil when this binary was built without
// it (no dist/index.html).
func UI() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}
