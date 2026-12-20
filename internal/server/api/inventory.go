package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// AssetInfo is what the latest ingested snapshot says about a host.
type AssetInfo struct {
	Hostname         string    `json:"hostname,omitempty"`
	MachineID        string    `json:"machine_id,omitempty"`
	Arch             string    `json:"arch,omitempty"`
	OS               string    `json:"os,omitempty"`
	OSID             string    `json:"os_id,omitempty"`
	OSVersionID      string    `json:"os_version_id,omitempty"`
	KernelRunning    string    `json:"kernel_running,omitempty"`
	KernelNewest     string    `json:"kernel_newest,omitempty"`
	RunningIsNewest  *bool     `json:"running_is_newest,omitempty"`
	RebootRequired   bool      `json:"reboot_required"`
	CollectorVersion string    `json:"collector_version,omitempty"`
	FirstSeen        time.Time `json:"first_seen"`
	// LastSeen is when the server received the latest snapshot;
	// CollectedAt is that snapshot's time by the host's clock.
	LastSeen    time.Time `json:"last_seen"`
	CollectedAt time.Time `json:"collected_at"`
	// ClockSkew is collected_at - last_seen in seconds.
	ClockSkew int64 `json:"clock_skew_seconds"`
	// Stale: not collected for longer than asset_stale_after.
	Stale bool `json:"stale"`
	// SharesMachineIDWith names other hosts reporting the same machine ID
	// (cloned VMs, golden images). They are never merged.
	SharesMachineIDWith []string `json:"shares_machine_id_with,omitempty"`
}

// CoverageInfo is what is known about a host from one collector. Status is
// the collector's last status, or "stale" after stale_after_runs failed
// runs in a row.
type CoverageInfo struct {
	Collector   string     `json:"collector"`
	Status      string     `json:"status"`
	Error       string     `json:"error,omitempty"`
	Warnings    int        `json:"warnings,omitempty"`
	LastRun     time.Time  `json:"last_run"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	Failures    int        `json:"failures,omitempty"`
}

// CoverageSummary counts collectors by state.
type CoverageSummary struct {
	OK     int `json:"ok"`
	Failed int `json:"failed"` // failed, but not stale yet
	Stale  int `json:"stale"`
	Other  int `json:"other"` // unsupported or skipped
	// ClockSkew is set when the host's clock was further off the server's
	// than clock_skew_tolerance at the latest snapshot: collected_at -
	// receipt, in seconds. Snapshots are ordered by receipt regardless.
	ClockSkew int64 `json:"clock_skew_seconds,omitempty"`
}

func (s *Server) assetInfo(a store.Asset, shared []string) *AssetInfo {
	return &AssetInfo{
		Hostname: a.Hostname, MachineID: a.MachineID, Arch: a.Arch, OS: a.OSPrettyName, OSID: a.OSID,
		OSVersionID: a.OSVersionID, KernelRunning: a.KernelRunning, KernelNewest: a.KernelNewest,
		RunningIsNewest: a.RunningIsNewest, RebootRequired: a.RebootRequired, CollectorVersion: a.CollectorVersion,
		FirstSeen: a.FirstSeen, LastSeen: a.LastSeen, CollectedAt: a.CollectedAt, ClockSkew: int64(a.ClockSkew / time.Second),
		Stale:               s.now().Sub(a.LastSeen) > s.assetStaleAfter,
		SharesMachineIDWith: shared,
	}
}

func (s *Server) coverageInfo(c store.Coverage) CoverageInfo {
	out := CoverageInfo{Collector: c.Collector, Status: c.Status, Error: c.Error, Warnings: c.Warnings,
		LastRun: c.LastRun, Failures: c.Failures}
	if !c.LastSuccess.IsZero() {
		t := c.LastSuccess
		out.LastSuccess = &t
	}
	if c.Status == "failed" && c.Failures >= s.staleAfterRuns {
		out.Status = "stale"
	}
	return out
}

// coverageSummary sums up the coverage of a host with asset a (zero if it
// has none).
func (s *Server) coverageSummary(list []store.Coverage, a store.Asset) *CoverageSummary {
	if len(list) == 0 {
		return nil
	}
	var sum CoverageSummary
	if a.ClockSkew > s.clockSkew || -a.ClockSkew > s.clockSkew {
		sum.ClockSkew = int64(a.ClockSkew / time.Second)
	}
	for _, c := range list {
		switch s.coverageInfo(c).Status {
		case "ok":
			sum.OK++
		case "failed":
			sum.Failed++
		case "stale":
			sum.Stale++
		default:
			sum.Other++
		}
	}
	return &sum
}

// addInventory adds the asset and its coverage to the view of one host.
func (s *Server) addInventory(r *http.Request, h store.Host, hi *HostInfo) error {
	a, err := s.store.AssetByHost(r.Context(), h.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	shared, err := s.store.SharedMachineIDs(r.Context())
	if err != nil {
		return err
	}
	var names []string
	if ids := shared[h.ID]; len(ids) > 0 {
		hosts, err := s.store.ListHosts(r.Context())
		if err != nil {
			return err
		}
		names = hostNames(hosts, ids)
	}
	hi.Asset = s.assetInfo(a, names)
	cov, err := s.store.CoverageByHost(r.Context(), h.ID)
	if err != nil {
		return err
	}
	hi.CoverageSummary = s.coverageSummary(cov, a)
	for _, c := range cov {
		hi.Coverage = append(hi.Coverage, s.coverageInfo(c))
	}
	return nil
}

// hostNames maps host IDs to names for the given IDs.
func hostNames(hosts []store.Host, ids []string) []string {
	byID := make(map[string]string, len(hosts))
	for _, h := range hosts {
		byID[h.ID] = h.Name
	}
	var out []string
	for _, id := range ids {
		if n, ok := byID[id]; ok {
			out = append(out, n)
		}
	}
	return out
}

// JournalInfo is one inventory change.
type JournalInfo struct {
	Host       string    `json:"host"`
	ObservedAt time.Time `json:"observed_at"`
	Subject    string    `json:"subject"`
	Workload   string    `json:"workload,omitempty"`
	Change     string    `json:"change"`
	Name       string    `json:"name"`
	Old        string    `json:"old,omitempty"`
	New        string    `json:"new,omitempty"`
}

const maxJournalLimit = 10000

// getJournal serves GET /api/v1/journal?host=&name=&since=&limit=. since is
// an RFC 3339 time or a duration back from now (e.g. 24h).
func (s *Server) getJournal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	jq := store.JournalQuery{Name: q.Get("name"), Limit: 100}
	if name := q.Get("host"); name != "" {
		h, err := s.store.HostByName(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no host named "+strconv.Quote(name))
			return
		}
		if err != nil {
			s.internalError(w, "journal: host lookup failed", err)
			return
		}
		jq.HostID = h.ID
	}
	if v := q.Get("since"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			jq.Since = s.now().Add(-d)
		} else if t, err := time.Parse(time.RFC3339, v); err == nil {
			jq.Since = t
		} else {
			writeError(w, http.StatusBadRequest, "since: want an RFC 3339 time or a duration such as 24h")
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxJournalLimit {
			writeError(w, http.StatusBadRequest, "limit: want 1 to "+strconv.Itoa(maxJournalLimit))
			return
		}
		jq.Limit = n
	}
	entries, err := s.store.Journal(r.Context(), jq)
	if err != nil {
		s.internalError(w, "journal failed", err)
		return
	}
	out := make([]JournalInfo, 0, len(entries))
	for _, j := range entries {
		out = append(out, JournalInfo{Host: j.HostName, ObservedAt: j.ObservedAt, Subject: j.Subject, Workload: j.Workload,
			Change: j.Change, Name: j.Name, Old: j.OldValue, New: j.NewValue})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

// WorkloadInfo is a systemd unit or container of a host.
type WorkloadInfo struct {
	Kind            string    `json:"kind"`
	Name            string    `json:"name"`
	ID              string    `json:"id,omitempty"` // container ID
	State           string    `json:"state"`
	SubState        string    `json:"sub_state,omitempty"`
	UnitType        string    `json:"unit_type,omitempty"`
	Package         string    `json:"package,omitempty"`
	Runtime         string    `json:"runtime,omitempty"`
	Image           string    `json:"image,omitempty"`
	ImageID         string    `json:"image_id,omitempty"`
	RepoDigests     []string  `json:"repo_digests,omitempty"`
	ComposeProject  string    `json:"compose_project,omitempty"`
	ComposeService  string    `json:"compose_service,omitempty"`
	OS              string    `json:"os,omitempty"`
	InventoryStatus string    `json:"inventory_status,omitempty"`
	InventoryError  string    `json:"inventory_error,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
}

func (s *Server) getWorkloads(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	list, err := s.store.WorkloadsByHost(r.Context(), h.ID)
	if err != nil {
		s.internalError(w, "workloads failed", err)
		return
	}
	out := make([]WorkloadInfo, 0, len(list))
	for _, wl := range list {
		wi := WorkloadInfo{Kind: wl.Kind, Name: wl.Name, State: wl.State, SubState: wl.SubState, UnitType: wl.UnitType,
			Package: wl.Package, Runtime: wl.Runtime, Image: wl.Image, ImageID: wl.ImageID, RepoDigests: wl.RepoDigests,
			ComposeProject: wl.ComposeProject, ComposeService: wl.ComposeService,
			OS: strings.TrimSpace(wl.OSID + " " + wl.OSVersionID), InventoryStatus: wl.InventoryStatus,
			InventoryError: wl.InventoryError, FirstSeen: wl.FirstSeen}
		if wl.Kind == store.WorkloadContainer {
			_, wi.ID, _ = strings.Cut(wl.Key, "/")
		}
		out = append(out, wi)
	}
	writeJSON(w, http.StatusOK, map[string]any{"workloads": out})
}

// PackageInfo is an installed package.
type PackageInfo struct {
	Name          string    `json:"name"`
	Arch          string    `json:"arch"`
	Version       string    `json:"version"`
	SourceName    string    `json:"source_name"`
	SourceVersion string    `json:"source_version"`
	Status        string    `json:"status"`
	FirstSeen     time.Time `json:"first_seen"`
	// Origin is the repository of a package not from the distribution
	// (ADR 0015, section 2), with how it was told; absent for the
	// distribution's own and on hosts not assessed.
	Origin      string `json:"origin,omitempty"`
	OriginBasis string `json:"origin_basis,omitempty"`
	OriginKind  string `json:"origin_kind,omitempty"` // other or backports
}

// getPackages serves the packages of a host, or with ?container=NAME of one
// of its containers.
func (s *Server) getPackages(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	var scope int64
	osID := ""
	if a, err := s.store.AssetByHost(r.Context(), h.ID); err == nil {
		osID = a.OSID
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, "packages failed", err)
		return
	}
	if name := r.URL.Query().Get("container"); name != "" {
		list, err := s.store.WorkloadsByHost(r.Context(), h.ID)
		if err != nil {
			s.internalError(w, "workloads failed", err)
			return
		}
		var matches []store.Workload
		for _, wl := range list {
			_, id, _ := strings.Cut(wl.Key, "/")
			if wl.Kind == store.WorkloadContainer && (wl.Name == name || strings.HasPrefix(id, name)) {
				matches = append(matches, wl)
			}
		}
		switch len(matches) {
		case 0:
			writeError(w, http.StatusNotFound, "no container "+strconv.Quote(name)+" on "+h.Name)
			return
		case 1:
			scope, osID = matches[0].ID, matches[0].OSID
		default:
			writeError(w, http.StatusConflict, "several containers match "+strconv.Quote(name)+"; use the container ID")
			return
		}
	}
	list, err := s.store.ComponentsByHost(r.Context(), h.ID, scope)
	if err != nil {
		s.internalError(w, "packages failed", err)
		return
	}
	origins, err := s.store.PackageOriginsByHost(r.Context(), h.ID)
	if err != nil {
		s.internalError(w, "packages failed", err)
		return
	}
	from := map[string]store.PackageOrigin{}
	for _, o := range origins {
		if o.Scope == scope {
			from[o.Name+":"+o.Arch] = o
		}
	}
	out := make([]PackageInfo, 0, len(list))
	for _, c := range list {
		o := from[c.Ref()]
		out = append(out, PackageInfo{Name: c.Name, Arch: c.Arch, Version: c.Version, SourceName: c.SourceName,
			SourceVersion: c.SourceVersion, Status: c.Status, FirstSeen: c.FirstSeen, Origin: o.Origin, OriginBasis: o.Basis, OriginKind: o.Kind})
	}
	resp := PackagesResponse{Packages: out}
	if d, ok := match.DistroOf(osID); ok {
		resp.Distribution = d.Name()
	}
	writeJSON(w, http.StatusOK, resp)
}

// PackagesResponse is a host's or container's packages, with the name of
// its distribution (Debian, Ubuntu) when Provenum matches it: what a
// package without an origin is from.
type PackagesResponse struct {
	Packages     []PackageInfo `json:"packages"`
	Distribution string        `json:"distribution,omitempty"`
}
