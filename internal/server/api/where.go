package api

import (
	"net/http"
	"strings"

	"github.com/ropslabs/provenum/internal/server/where"
)

// WhereResponse is the answer to GET /api/v1/where?q=… (ADR 0015,
// section 2): where a package, image, unit or process runs, or how a CVE
// stands on every host and container.
type WhereResponse = where.Result

// getWhere answers "where does it run, am I affected?". q is a name with
// an optional version ("openssl 3.0.15"), an image reference or digest,
// or a CVE ID; version may also be given on its own.
func (s *Server) getWhere(w http.ResponseWriter, r *http.Request) {
	text := r.URL.Query().Get("q")
	if v := strings.TrimSpace(r.URL.Query().Get("version")); v != "" {
		text += " " + v
	}
	q, err := where.Parse(text)
	if err != nil {
		writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), where.ErrQuery.Error()+": "))
		return
	}
	res, err := where.Search(r.Context(), s.store, q, text)
	if err != nil {
		s.internalError(w, "search failed", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
