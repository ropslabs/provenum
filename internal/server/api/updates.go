package api

import (
	"net/http"

	"github.com/ropslabs/provenum/internal/server/match"
)

// UpdatesResponse is a host's routine updates at level 2 (ADR 0015,
// section 4): each package apt upgrade would install, whether it brings
// security fixes, and the restarts and reboot that follow.
type UpdatesResponse = match.UpdateList

// getUpdates computes the list from the host's latest snapshot.
func (s *Server) getUpdates(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	list, err := match.ListUpdates(r.Context(), s.store, h.ID)
	if err != nil {
		s.internalError(w, "pending updates failed", err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}
