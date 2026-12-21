package api

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// ActionInfo is an action at level 1 of the progressive disclosure
// (ARCHITECTURE §6): what to do, how urgent, and why.
type ActionInfo struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Variant string `json:"variant,omitempty"` // apt-sources: refresh, add-security, enable-esm; image-rebuild: ubuntu-pro
	Title   string `json:"title"`
	// Source is the source package of a package-upgrade (what the UI's
	// "watch" button puts on the watchlist).
	Source string `json:"source,omitempty"`
	// Effect: what it achieves, the line under the title at level 1.
	Effect   string `json:"effect,omitempty"`
	Priority int    `json:"priority"` // 0 (P0, most urgent) to 3 (P3)
	// Reasons say what the priority is based on, always (ADR 0010).
	Reasons []string `json:"reasons"`
	// Impact names what the action causes: restarts, reboots.
	Impact []string `json:"impact,omitempty"`
	// NotClosed counts what it leaves open, per cause ("10 CVEs: no fix
	// in Debian yet"): why it closes fewer than are open.
	NotClosed []string `json:"not_closed,omitempty"`
	// Closes of Advisories: "closes 2 of 3 CVEs" (vulnerability actions).
	Closes     int `json:"closes,omitempty"`
	Advisories int `json:"advisories,omitempty"`
	// InUse is how many targets use what it fixes.
	InUse int `json:"in_use"`
	// Hosts are the names of its targets' hosts, most urgent first, each
	// once (an image action has several containers on one host).
	Hosts     []string   `json:"hosts"`
	Status    string     `json:"status"` // open, closed
	OpenedAt  time.Time  `json:"opened_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	ClosedAt  *time.Time `json:"closed_at,omitempty"`
}

// ActionsResponse is the action queue.
type ActionsResponse struct {
	Actions []ActionInfo `json:"actions"`
}

// ActionTargetInfo is one host of an action (level 2), or one container
// of an image action: its priority there, what the action does on it, and
// what runs there.
type ActionTargetInfo struct {
	Host   string `json:"host"`
	HostID string `json:"host_id"`
	// Container is the container's name (image actions).
	Container string   `json:"container,omitempty"`
	Archived  bool     `json:"archived,omitempty"`
	Priority  int      `json:"priority"`
	Detail    []string `json:"detail,omitempty"`
	// Packages: what a package-upgrade installs there (binary package,
	// architecture, installed version, apt candidate).
	Packages []store.PackageUpgrade `json:"packages,omitempty"`
	Findings []int64                `json:"findings,omitempty"`
	// Use sums up its findings' use: yes, privileged, unknown or no; ""
	// for a target without findings. UsedBy are the services (or "other
	// processes") using the packages the action concerns; Privileged
	// their setuid, setgid or capability programs; UseUnknown why use is
	// not known.
	Use        string   `json:"use,omitempty"`
	UsedBy     []string `json:"used_by,omitempty"`
	Privileged []string `json:"privileged,omitempty"`
	UseUnknown []string `json:"use_unknown,omitempty"`
}

// ActionDetail is an action with its targets (level 2) and, on request,
// the evidence of each finding (level 3).
type ActionDetail struct {
	ActionInfo
	Targets  []ActionTargetInfo `json:"targets"`
	Evidence []FindingEvidence  `json:"evidence,omitempty"`
	// Sources credit the data the evidence comes from (docs/feeds.md).
	Sources []string `json:"sources,omitempty"`
}

// FindingEvidence is one finding with everything it is based on (level 3).
type FindingEvidence struct {
	ID   int64  `json:"id"`
	Host string `json:"host"`
	// Container is the container's name for a finding in a container.
	Container   string                `json:"container,omitempty"`
	Ecosystem   string                `json:"ecosystem"`
	Source      string                `json:"source"`
	Advisory    string                `json:"advisory"`
	State       string                `json:"state"`
	Unconfirmed string                `json:"unconfirmed,omitempty"`
	Installed   string                `json:"installed"`
	Fixed       string                `json:"fixed_version,omitempty"`
	Binaries    []store.FindingBinary `json:"binaries,omitempty"`
	// Reasons: why it is fix_published, or what it waits for.
	Reasons []string    `json:"reasons,omitempty"`
	Restart []string    `json:"restart,omitempty"`
	Reboot  bool        `json:"reboot,omitempty"`
	Usage   store.Usage `json:"usage"`
	// Priority is the finding's own, Basis why (the same rules as the
	// action's).
	Priority      int       `json:"priority"`
	Basis         []string  `json:"basis"`
	KEV           *KEVInfo  `json:"kev,omitempty"`
	EPSS          *EPSSInfo `json:"epss,omitempty"`
	Urgency       string    `json:"urgency,omitempty"`
	TrackerStatus string    `json:"tracker_status,omitempty"`
	NoDSA         string    `json:"no_dsa,omitempty"`
	NoDSAReason   string    `json:"no_dsa_reason,omitempty"`
	// SecuritySupport: Debian limits or ends the security support of the
	// source package (debian-security-support), e.g. "Debian security
	// support for mupdf ended on 2026-03-01: no further security fixes".
	SecuritySupport string `json:"security_support,omitempty"`
	// NewerReleases: for a finding in an Ubuntu container only Ubuntu Pro
	// fixes, what the standard archive of each newer release with standard
	// support has (the ubuntu-pro image action counts them).
	NewerReleases []string  `json:"newer_releases,omitempty"`
	Links         []string  `json:"links"`
	OpenedAt      time.Time `json:"opened_at"`
	// Events are the finding's state changes, oldest first (the journal).
	Events []FindingEventInfo `json:"events"`
}

// KEVInfo is a finding's entry in CISA's Known Exploited Vulnerabilities.
type KEVInfo struct {
	DateAdded  string `json:"date_added"`
	DueDate    string `json:"due_date,omitempty"`
	Ransomware bool   `json:"ransomware,omitempty"`
	Name       string `json:"name,omitempty"`
	// CISA's texts: what it is, what to do, notes (often vendor links).
	Description    string `json:"description,omitempty"`
	RequiredAction string `json:"required_action,omitempty"`
	Notes          string `json:"notes,omitempty"`
}

// kevInfo is a KEV entry as the API shows it.
func kevInfo(k store.KEVEntry) *KEVInfo {
	return &KEVInfo{DateAdded: k.DateAdded, DueDate: k.DueDate, Ransomware: k.Ransomware, Name: k.Name,
		Description: k.ShortDescription, RequiredAction: k.RequiredAction, Notes: k.Notes}
}

// EPSSInfo is a finding's EPSS score (FIRST) and its date.
type EPSSInfo struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

// FindingEventInfo is one state change of a finding.
type FindingEventInfo struct {
	At      time.Time `json:"at"`
	From    string    `json:"from,omitempty"`
	To      string    `json:"to"`
	Reasons []string  `json:"reasons,omitempty"`
}

func actionInfo(a store.Action, names map[string]string) ActionInfo {
	ai := ActionInfo{ID: a.ID, Kind: a.Kind, Variant: a.Variant, Title: a.Title, Effect: a.Effect, Priority: a.Priority,
		Reasons: nonNil(a.Reasons), Impact: a.Impact, NotClosed: a.NotClosed, Closes: a.Closes, Advisories: a.Advisories, InUse: a.InUse,
		Hosts: []string{}, Status: a.Status, OpenedAt: a.OpenedAt, UpdatedAt: a.UpdatedAt, ClosedAt: optTime(a.ClosedAt)}
	for _, t := range a.Targets {
		if n := hostName(names, t.HostID); !slices.Contains(ai.Hosts, n) {
			ai.Hosts = append(ai.Hosts, n)
		}
	}
	if a.Kind == store.ActionPackageUpgrade {
		if i := strings.LastIndexByte(a.Key, ':'); i >= 0 {
			ai.Source = a.Key[i+1:]
		}
	}
	return ai
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func hostName(names map[string]string, id string) string {
	if n, ok := names[id]; ok {
		return n
	}
	return id
}

// actionQuery is the action queue's filter.
type actionQuery struct {
	status     string // open, closed, all
	priorities map[int]bool
	kinds      map[string]bool
	hostID     string
}

func parseActionQuery(q url.Values, hostID func(string) (string, error)) (actionQuery, error) {
	aq := actionQuery{status: q.Get("status")}
	switch aq.status {
	case "":
		aq.status = store.ActionOpen
	case store.ActionOpen, store.ActionClosed, "all":
	default:
		return aq, fmt.Errorf("status %q: want open, closed or all", aq.status)
	}
	// Without a priority the queue is the alerts, P0 and P1 (ADR 0015):
	// P2 and P3 are routine updates (GET /api/v1/routine), still listed
	// with priority=P2,P3 or priority=all.
	ps := splitList(q["priority"])
	if len(ps) == 0 {
		aq.priorities = map[int]bool{0: true, 1: true}
	}
	if slices.Equal(ps, []string{"all"}) {
		ps = nil
	}
	for _, p := range ps {
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(p), "P"))
		if err != nil || n < 0 || n > 3 {
			return aq, fmt.Errorf("priority %q: want P0 to P3, or all", p)
		}
		if aq.priorities == nil {
			aq.priorities = map[int]bool{}
		}
		aq.priorities[n] = true
	}
	kinds := []string{store.ActionPackageUpgrade, store.ActionServiceRestart, store.ActionHostReboot, store.ActionOSMigration,
		store.ActionAptSources, store.ActionImageRefresh, store.ActionImageRebuild}
	for _, k := range splitList(q["kind"]) {
		if !slices.Contains(kinds, k) {
			return aq, fmt.Errorf("kind %q: want one of %s", k, strings.Join(kinds, ", "))
		}
		if aq.kinds == nil {
			aq.kinds = map[string]bool{}
		}
		aq.kinds[k] = true
	}
	if name := q.Get("host"); name != "" {
		id, err := hostID(name)
		if err != nil {
			return aq, err
		}
		aq.hostID = id
	}
	return aq, nil
}

// splitList accepts repeated and comma-separated values.
func splitList(vs []string) []string {
	var out []string
	for _, v := range vs {
		for p := range strings.SplitSeq(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func (aq actionQuery) match(a store.Action) bool {
	if aq.status != "all" && a.Status != aq.status {
		return false
	}
	if aq.priorities != nil && !aq.priorities[a.Priority] {
		return false
	}
	if aq.kinds != nil && !aq.kinds[a.Kind] {
		return false
	}
	if aq.hostID != "" && !slices.ContainsFunc(a.Targets, func(t store.ActionTarget) bool { return t.HostID == aq.hostID }) {
		return false
	}
	return true
}

// hostNames maps every host's ID to its name, archived hosts included.
func (s *Server) hostNames(r *http.Request) (map[string]string, map[string]bool, error) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		return nil, nil, err
	}
	names, archived := make(map[string]string, len(hosts)), map[string]bool{}
	for _, h := range hosts {
		names[h.ID] = h.Name
		if !h.ArchivedAt.IsZero() {
			archived[h.ID] = true
		}
	}
	return names, archived, nil
}

var errUnknownHost = errors.New("no such host")

func (s *Server) listActions(w http.ResponseWriter, r *http.Request) {
	names, _, err := s.hostNames(r)
	if err != nil {
		s.internalError(w, "list hosts failed", err)
		return
	}
	aq, err := parseActionQuery(r.URL.Query(), func(name string) (string, error) {
		for id, n := range names {
			if n == name {
				return id, nil
			}
		}
		return "", fmt.Errorf("%w %q", errUnknownHost, name)
	})
	if errors.Is(err, errUnknownHost) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	all, err := s.store.ActionsBrief(r.Context(), aq.status != store.ActionOpen)
	if err != nil {
		s.internalError(w, "list actions failed", err)
		return
	}
	resp := ActionsResponse{Actions: []ActionInfo{}}
	for _, a := range all {
		if aq.match(a) {
			resp.Actions = append(resp.Actions, actionInfo(a, names))
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getAction(w http.ResponseWriter, r *http.Request) {
	evidence, err := boolParam(r, "evidence")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := s.store.ActionByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such action")
		return
	}
	if err != nil {
		s.internalError(w, "get action failed", err)
		return
	}
	names, archived, err := s.hostNames(r)
	if err != nil {
		s.internalError(w, "list hosts failed", err)
		return
	}
	var ids []int64
	for _, t := range a.Targets {
		ids = append(ids, t.Findings...)
	}
	findings, err := s.store.FindingsByIDs(r.Context(), ids)
	if err != nil {
		s.internalError(w, "get findings failed", err)
		return
	}
	byID := make(map[int64]store.Finding, len(findings))
	for _, f := range findings {
		byID[f.ID] = f
	}
	d := ActionDetail{ActionInfo: actionInfo(a, names), Targets: []ActionTargetInfo{}}
	for _, t := range a.Targets {
		ti := ActionTargetInfo{Host: hostName(names, t.HostID), HostID: t.HostID, Container: t.Container,
			Archived: archived[t.HostID], Priority: t.Priority, Detail: t.Detail, Packages: t.Packages, Findings: t.Findings}
		if t.Container != "" {
			// The use of packages in a container is not recorded.
			d.Targets = append(d.Targets, ti)
			continue
		}
		var usages []store.Usage
		for _, id := range t.Findings {
			if f, ok := byID[id]; ok {
				usages = append(usages, f.Usage)
				ti.UsedBy = appendNew(ti.UsedBy, f.Usage.By...)
				ti.Privileged = appendNew(ti.Privileged, f.Usage.Files...)
				ti.UseUnknown = appendNew(ti.UseUnknown, f.Usage.Unknown...)
			}
		}
		ti.Use = useOf(usages)
		d.Targets = append(d.Targets, ti)
	}
	if evidence {
		if d.Evidence, err = s.evidence(r, findings, names); err != nil {
			s.internalError(w, "get evidence failed", err)
			return
		}
		d.Sources = evidenceSources(d.Evidence)
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) evidence(r *http.Request, findings []store.Finding, names map[string]string) ([]FindingEvidence, error) {
	data, err := actions.LoadData(r.Context(), s.store, s.alerts, s.now(), findings)
	if err != nil {
		return nil, err
	}
	ubuntu, err := s.ubuntuReleases(r, findings)
	if err != nil {
		return nil, err
	}
	states := map[string]store.MatchState{}
	containers := map[string]map[int64]actions.ContainerInfo{} // host ID -> workload ID
	out := make([]FindingEvidence, 0, len(findings))
	for _, f := range findings {
		st, ok := states[f.HostID]
		if !ok {
			if st, err = s.store.MatchStateByHost(r.Context(), f.HostID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			states[f.HostID] = st
		}
		p, basis := actions.Explain(f, data)
		var container string
		if f.Scope != 0 {
			cs, ok := containers[f.HostID]
			if !ok {
				if cs, err = s.containerInfos(r, f.HostID); err != nil {
					return nil, err
				}
				containers[f.HostID] = cs
			}
			c := cs[f.Scope]
			container = c.Name
			p, basis = actions.ExplainContainer(f, data, c)
		}
		fe := FindingEvidence{ID: f.ID, Host: hostName(names, f.HostID), Container: container, Ecosystem: f.Ecosystem, Source: f.Source,
			Advisory: f.Advisory, State: f.State, Unconfirmed: f.Unconfirmed, Installed: f.Installed, Fixed: f.FixedVersion,
			Binaries: f.Binaries, Reasons: f.Reasons, Restart: f.Restart, Reboot: f.Reboot, Usage: f.Usage,
			Priority: p, Basis: basis, Urgency: f.Urgency, TrackerStatus: f.TrackerStatus, NoDSA: f.NoDSA,
			NoDSAReason: f.NoDSAReason, Links: advisoryLinks(f), OpenedAt: f.OpenedAt, Events: []FindingEventInfo{}}
		if k, ok := data.KEV[f.Advisory]; ok {
			fe.KEV = kevInfo(k)
		}
		if e, ok := data.EPSS[f.Advisory]; ok {
			fe.EPSS = &EPSSInfo{Score: e.EPSS, Percentile: e.Percentile, Date: data.EPSSDate}
		}
		if l, ok := actions.SupportOf(st, f.Source); ok {
			fe.SecuritySupport = actions.SupportNote(l)
		}
		if base, ok := proOnlyBase(f); ok && ubuntu != nil {
			fe.NewerReleases = ubuntu.Evidence(base, f.Advisory, f.Source)
		}
		events, err := s.store.FindingEvents(r.Context(), f.ID)
		if err != nil {
			return nil, err
		}
		for _, e := range events {
			fe.Events = append(fe.Events, FindingEventInfo{At: e.At, From: e.From, To: e.To, Reasons: e.Reasons})
		}
		out = append(out, fe)
	}
	slices.SortStableFunc(out, func(a, b FindingEvidence) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.Advisory, b.Advisory), strings.Compare(a.Host, b.Host))
	})
	return out, nil
}

// proOnlyBase is the Ubuntu release of a container finding only Ubuntu Pro
// fixes.
func proOnlyBase(f store.Finding) (string, bool) {
	base, ok := strings.CutPrefix(f.Ecosystem, "Ubuntu:")
	return base, ok && f.Scope != 0 && actions.ProOnly(f)
}

// ubuntuReleases reads, when a container finding only Ubuntu Pro fixes is
// among findings, what newer Ubuntu releases have of them; nil otherwise.
func (s *Server) ubuntuReleases(r *http.Request, findings []store.Finding) (*actions.UbuntuReleases, error) {
	var advs []string
	for _, f := range findings {
		if _, ok := proOnlyBase(f); ok {
			advs = append(advs, f.Advisory)
		}
	}
	if advs == nil {
		return nil, nil
	}
	slices.Sort(advs)
	return actions.LoadUbuntuReleases(r.Context(), s.store, s.alerts, s.now(), slices.Compact(advs))
}

// containerInfos are a host's containers by workload ID, as the actions
// see them.
func (s *Server) containerInfos(r *http.Request, hostID string) (map[int64]actions.ContainerInfo, error) {
	ws, err := s.store.WorkloadsByHost(r.Context(), hostID)
	if err != nil {
		return nil, err
	}
	out := map[int64]actions.ContainerInfo{}
	for _, w := range ws {
		if w.Kind == store.WorkloadContainer {
			out[w.ID] = actions.ContainerInfoOf(store.HostWorkload{HostID: hostID, Workload: w})
		}
	}
	return out, nil
}

// useOf sums up the use of a target's findings: in use beats privileged
// beats unknown beats not in use.
func useOf(us []store.Usage) string {
	if len(us) == 0 {
		return ""
	}
	use := store.UsageNo
	for _, u := range us {
		switch {
		case u.InUse == store.UsageYes:
			return store.UsageYes
		case u.Privileged == store.UsageYes:
			use = "privileged"
		case use == store.UsageNo && (u.InUse != store.UsageNo || u.Privileged != store.UsageNo):
			use = store.UsageUnknown
		}
	}
	return use
}

// evidenceSources credit the feeds the evidence is based on.
func evidenceSources(ev []FindingEvidence) []string {
	used := map[string]bool{}
	for _, e := range ev {
		switch {
		case strings.HasPrefix(e.Ecosystem, "Debian:"):
			used["debian-tracker"] = true
		case strings.HasPrefix(e.Ecosystem, "Ubuntu:"):
			used[feeds.UbuntuFeed] = true
		}
		if e.KEV != nil {
			used["kev"] = true
		}
		if e.EPSS != nil {
			used["epss"] = true
		}
	}
	var out []string
	for _, src := range feeds.Defaults() {
		if used[src.Name] {
			out = append(out, src.Attribution)
		}
	}
	return out
}

// advisoryLinks point to the advisory's source data.
func advisoryLinks(f store.Finding) []string {
	links := []string{}
	if l := actions.TrackerLink(f.Ecosystem, f.Advisory); l != "" {
		links = append(links, l)
	}
	if strings.HasPrefix(f.Advisory, "CVE-") {
		links = append(links, "https://www.cve.org/CVERecord?id="+url.QueryEscape(f.Advisory))
	}
	return links
}

func appendNew(list []string, items ...string) []string {
	for _, it := range items {
		if !slices.Contains(list, it) {
			list = append(list, it)
		}
	}
	return list
}

func boolParam(r *http.Request, name string) (bool, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s %q: want true or false", name, v)
	}
	return b, nil
}
