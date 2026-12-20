package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/store"
)

// The operator's watchlist (ADR 0015): what an operator watches. A watched
// item with an open finding is an alert. Reading needs the scope read,
// changing it plan (an AI agent may propose what to watch; nothing about
// it approves an operation); every change is in the audit log.
//
// GET /api/v1/watchlist keeps its old meaning ("No fix yet") for one
// release; the operator's list is under /api/v1/watchlist/entries.

// WatchRequest adds an entry: kind "cve", "package" (a source package;
// a binary package name is turned into its source), "binary" (one binary
// package only) or "image".
type WatchRequest struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// WatchlistResponse lists the entries, oldest first.
type WatchlistResponse struct {
	Entries []WatchEntryInfo `json:"entries"`
	// UnmatchedHosts counts the active hosts not assessed (no inventory or
	// no advisory data for their release): what a watched item does there
	// is unknown.
	UnmatchedHosts int `json:"unmatched_hosts"`
	// UnmatchedContainers counts their running containers not assessed
	// (packages not collected, not Debian, no data for the release).
	UnmatchedContainers int `json:"unmatched_containers"`
}

// WatchEntryInfo is one entry and where its open findings stand.
type WatchEntryInfo struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Label string `json:"label"` // "CVE-2024-4577", "package php8.2"
	// Also: what else the entry matches, "also libssl3t64 (renamed for
	// 64-bit time_t)" for binary package libssl3.
	Also    string    `json:"also,omitempty"`
	AddedBy string    `json:"added_by"`
	AddedAt time.Time `json:"added_at"`
	// Status is one line: "4 advisories open on 3 hosts: action on 3, no
	// fix yet on 1".
	Status string `json:"status"`
	// Computed: the action service has computed the entry (false right
	// after it was added); the counts below are 0 until then.
	Computed bool `json:"computed"`
	// WithoutAction: open findings that no action fixes (no fix yet, not
	// installable, unconfirmed): an alert the queue has no action for.
	WithoutAction  bool `json:"without_action"`
	Hosts          int  `json:"hosts"`
	Action         int  `json:"action"`
	NoFix          int  `json:"no_fix"`
	NotInstallable int  `json:"not_installable"`
	Unconfirmed    int  `json:"unconfirmed"`
	// The running containers of active hosts with open findings, by where
	// they stand: fixed in Debian (pull or rebuild the image: a container
	// alert), no fix in Debian yet, unconfirmed; stopped ones make no
	// alert.
	Containers           int `json:"containers"`
	ContainerFixed       int `json:"container_fixed"`
	ContainerNoFix       int `json:"container_no_fix"`
	ContainerUnconfirmed int `json:"container_unconfirmed"`
	ContainersStopped    int `json:"containers_stopped"`
	// An image entry: the running containers of the image, and of them
	// the ones not assessed, with why.
	ImageContainers  int      `json:"image_containers"`
	ImageNotAssessed int      `json:"image_not_assessed"`
	NotAssessedWhy   []string `json:"not_assessed_why"`
	Advisories       int      `json:"advisories"`
	KEV              int      `json:"kev"`
	Sources          []string `json:"sources"`
	// Set only in the answer to adding an entry: the binary package name
	// asked for when the entry watches its source instead, and a note for
	// the operator ("libssl3 → watching source openssl").
	ResolvedFrom string `json:"resolved_from,omitempty"`
	Note         string `json:"note,omitempty"`
}

// WatchedCount is the watchlist at level 0.
type WatchedCount struct {
	Entries int `json:"entries"`
	// WithoutAction: entries with open findings no action fixes.
	WithoutAction int `json:"without_action"`
}

func (s *Server) listWatchlist(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.Watchlist(r.Context())
	if err != nil {
		s.internalError(w, "watchlist failed", err)
		return
	}
	stored, _, _, err := actions.LoadOverview(r.Context(), s.store, false)
	if err != nil {
		s.internalError(w, "watchlist failed", err)
		return
	}
	byID := map[int64]actions.WatchedItem{}
	for _, it := range stored.Overview.Watched {
		byID[it.Entry.ID] = it
	}
	o := stored.Overview
	resp := WatchlistResponse{Entries: make([]WatchEntryInfo, 0, len(entries)), UnmatchedHosts: o.WatchUnmatched,
		UnmatchedContainers: o.WatchUnmatchedContainers}
	for _, e := range entries {
		it, ok := byID[e.ID]
		resp.Entries = append(resp.Entries, watchEntryInfo(e, it, ok, o.WatchUnmatched, o.WatchUnmatchedContainers))
	}
	writeJSON(w, http.StatusOK, resp)
}

func watchEntryInfo(e store.WatchEntry, it actions.WatchedItem, computed bool, unmatchedHosts, unmatchedContainers int) WatchEntryInfo {
	info := WatchEntryInfo{ID: e.ID, Kind: e.Kind, Value: e.Value, Label: actions.WatchLabel(e), Also: actions.WatchAlso(e), AddedBy: e.AddedBy,
		AddedAt: e.AddedAt, Computed: computed, Sources: []string{}, NotAssessedWhy: []string{}}
	if computed {
		info.WithoutAction = it.WithoutAction()
		info.Hosts, info.Action, info.NoFix, info.NotInstallable, info.Unconfirmed = it.Hosts, it.Action, it.NoFix, it.NotInstallable, it.Unconfirmed
		info.Containers, info.ContainerFixed, info.ContainerNoFix, info.ContainerUnconfirmed, info.ContainersStopped =
			it.Containers, it.ContainerFixed, it.ContainerNoFix, it.ContainerUnconfirmed, it.ContainersStopped
		info.ImageContainers, info.ImageNotAssessed = it.ImageContainers, it.ImageNotAssessed
		info.Advisories, info.KEV = it.Advisories, it.KEV
		if it.Sources != nil {
			info.Sources = it.Sources
		}
		if it.NotAssessedWhy != nil {
			info.NotAssessedWhy = it.NotAssessedWhy
		}
	}
	info.Status = watchStatus(info, unmatchedHosts, unmatchedContainers)
	return info
}

// watchStatus says in one line where an entry's open findings stand:
// "4 advisories open on 3 hosts and in 1 container: action on 3, no fix yet
// on 1, pull or rebuild the image of 1 container".
func watchStatus(e WatchEntryInfo, unmatchedHosts, unmatchedContainers int) string {
	if !e.Computed {
		return "being computed"
	}
	image := e.Kind == store.WatchImage
	var unknown []string
	switch {
	case image && e.ImageNotAssessed > 0:
		unknown = append(unknown, fmt.Sprintf("not assessed in %d %s (%s)", e.ImageNotAssessed,
			plural(e.ImageNotAssessed, "container", "containers"), strings.Join(e.NotAssessedWhy, "; ")))
	case !image:
		if unmatchedHosts > 0 {
			unknown = append(unknown, fmt.Sprintf("unknown on %d %s (not assessed)", unmatchedHosts, plural(unmatchedHosts, "host", "hosts")))
		}
		if unmatchedContainers > 0 {
			unknown = append(unknown, fmt.Sprintf("unknown in %d %s (not assessed)", unmatchedContainers,
				plural(unmatchedContainers, "container", "containers")))
		}
	}
	if e.ContainersStopped > 0 {
		unknown = append(unknown, fmt.Sprintf("%d stopped %s with open findings (no alert)", e.ContainersStopped,
			plural(e.ContainersStopped, "container", "containers")))
	}
	tail := ""
	if len(unknown) > 0 {
		tail = "; " + strings.Join(unknown, "; ")
	}
	if e.Hosts == 0 && e.Containers == 0 {
		switch {
		case image && e.ImageContainers == 0:
			return "no running container of this image" + tail
		case image:
			return fmt.Sprintf("no open finding in its %d running %s", e.ImageContainers, plural(e.ImageContainers, "container", "containers")) + tail
		}
		return "no open finding on the assessed hosts and containers" + tail
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{{e.Action, "action on %d"}, {e.NoFix, "no fix yet on %d"}, {e.NotInstallable, "fix not installable on %d"}, {e.Unconfirmed, "unconfirmed on %d"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf(p.what, p.n))
		}
	}
	for _, p := range []struct {
		n    int
		what string
	}{{e.ContainerFixed, "pull or rebuild the image of %d %s"}, {e.ContainerNoFix, "no fix yet in %d %s"}, {e.ContainerUnconfirmed, "unconfirmed in %d %s"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf(p.what, p.n, plural(p.n, "container", "containers")))
		}
	}
	var where []string
	if e.Hosts > 0 {
		where = append(where, fmt.Sprintf("on %d %s", e.Hosts, plural(e.Hosts, "host", "hosts")))
	}
	if e.Containers > 0 {
		where = append(where, fmt.Sprintf("in %d %s", e.Containers, plural(e.Containers, "container", "containers")))
	}
	head := "open " + strings.Join(where, " and ")
	switch {
	case e.Kind == store.WatchCVE && e.KEV > 0:
		head = "in CISA KEV, " + head
	case e.Kind != store.WatchCVE:
		head = fmt.Sprintf("%d %s %s", e.Advisories, plural(e.Advisories, "advisory", "advisories"), head)
		if e.KEV > 0 {
			head += fmt.Sprintf(" (%d in CISA KEV)", e.KEV)
		}
	}
	return head + ": " + strings.Join(parts, ", ") + tail
}

func (s *Server) addWatch(w http.ResponseWriter, r *http.Request) {
	var req WatchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	value, err := actions.NormalizeWatch(kind, req.Value)
	if err != nil {
		writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), actions.ErrWatchValue.Error()+": "))
		return
	}
	actor := callerFrom(r.Context()).principal.Actor()
	res, err := actions.ResolveWatch(r.Context(), s.store, store.WatchEntry{Kind: kind, Value: value, AddedBy: actor, AddedAt: s.now().UTC()})
	switch {
	case errors.Is(err, actions.ErrWatchAmbiguous):
		writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), actions.ErrWatchAmbiguous.Error()+": "))
		return
	case err != nil:
		s.internalError(w, "add to watchlist failed", err)
		return
	}
	e, err := s.store.AddWatch(r.Context(), res.Entry,
		func(e store.WatchEntry) store.AuditEntry {
			return s.audit(r, "watchlist.add", "watchlist:"+strconv.FormatInt(e.ID, 10), map[string]any{"kind": e.Kind, "value": e.Value})
		})
	switch {
	case errors.Is(err, store.ErrExists):
		msg := actions.WatchLabel(res.Entry) + " is already on the watchlist"
		if res.From != "" {
			msg += fmt.Sprintf(" (%s is built from %s)", res.From, res.Entry.Value)
		}
		writeError(w, http.StatusConflict, msg)
		return
	case err != nil:
		s.internalError(w, "add to watchlist failed", err)
		return
	}
	s.log.Info("watchlist entry added", "entry", actions.WatchLabel(e), "by", actor)
	s.watchlistChanged()
	info := watchEntryInfo(e, actions.WatchedItem{}, false, 0, 0)
	info.ResolvedFrom, info.Note = res.From, res.Note
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) removeWatch(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "id: want the number of a watchlist entry")
		return
	}
	e, err := s.store.RemoveWatch(r.Context(), id, func(e store.WatchEntry) store.AuditEntry {
		return s.audit(r, "watchlist.remove", "watchlist:"+strconv.FormatInt(e.ID, 10), map[string]any{"kind": e.Kind, "value": e.Value})
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, fmt.Sprintf("no watchlist entry %d", id))
		return
	case err != nil:
		s.internalError(w, "remove from watchlist failed", err)
		return
	}
	s.log.Info("watchlist entry removed", "entry", actions.WatchLabel(e), "by", callerFrom(r.Context()).principal.Actor())
	s.watchlistChanged()
	writeJSON(w, http.StatusOK, watchEntryInfo(e, actions.WatchedItem{}, false, 0, 0))
}

// watchlistChanged recomputes every action (priorities depend on the
// list) and every host's findings (a watched kernel CVE without data for an
// Ubuntu host's variant is to check).
func (s *Server) watchlistChanged() {
	if s.watchChanged != nil {
		s.watchChanged()
	}
	if s.hostsChanged != nil {
		s.hostsChanged()
	}
}

// watchedCount counts the watchlist for the summary.
func watchedCount(items []actions.WatchedItem) WatchedCount {
	c := WatchedCount{Entries: len(items)}
	for _, it := range items {
		if it.WithoutAction() {
			c.WithoutAction++
		}
	}
	return c
}
