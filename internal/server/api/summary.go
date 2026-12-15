package api

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// SummaryResponse is level 0 (ARCHITECTURE §6): one sentence and the
// counts behind it, and what no action covers: known exploited
// vulnerabilities without a fix, published fixes that are not installable,
// coverage gaps, OS support ending soon, feed freshness.
type SummaryResponse struct {
	GeneratedAt time.Time `json:"generated_at"`
	// OverviewAt is when the action service last computed the actions and
	// the overview of the findings; nil before it has (ADR 0013). Hosts,
	// coverage gaps and feed freshness are read at GeneratedAt.
	OverviewAt *time.Time `json:"overview_at,omitempty"`
	Sentence   string     `json:"sentence"`
	Hosts      int        `json:"hosts"` // active hosts
	Alerts     AlertCount `json:"alerts"`
	// ContainerAlerts are the running containers with findings in CISA
	// KEV (P0) or on the watchlist (P1), most urgent first, until the
	// image actions of ROADMAP M3b; they count in Alerts.
	ContainerAlerts []ContainerAlertInfo `json:"container_alerts"`
	// Watched counts the operator's watchlist, and the entries with open
	// findings no action fixes (ADR 0015).
	Watched WatchedCount `json:"watched"`
	// Routine sums up the routine updates: everything outside the alert
	// classes (ADR 0015); the line per host is GET /api/v1/routine.
	Routine RoutineSummary `json:"routine"`
	// KEV counts the known exploited vulnerabilities no action fixes, per
	// source package: "no fix" is not "no urgency" (ARCHITECTURE §5.3).
	KEV            KEVWithoutFixInfo   `json:"kev_without_fix"`
	NotInstallable NotInstallableInfo  `json:"not_installable"`
	Gaps           []HostGaps          `json:"coverage_gaps"`
	SupportEnding  []SupportEndingInfo `json:"os_support_ending"`
	// SecuritySupportEnded: installed packages whose Debian security
	// support ended (no further fixes); SecuritySupportEnding: it ends
	// within 90 days (debian-security-support).
	SecuritySupportEnded  []PackageSupportInfo `json:"security_support_ended"`
	SecuritySupportEnding []PackageSupportInfo `json:"security_support_ending"`
	// Feeds is every feed's freshness; nil when the server does not sync
	// feeds.
	Feeds []FeedFreshness `json:"feeds"`
	// Unconfirmed counts the findings Provenum cannot decide reliably:
	// they create no actions and need a review (ADR 0010).
	Unconfirmed UnconfirmedCounts `json:"unconfirmed"`
}

// UnconfirmedCounts counts the unconfirmed findings by cause.
type UnconfirmedCounts struct {
	Findings int         `json:"findings"`
	Hosts    int         `json:"hosts"`
	KEV      int         `json:"kev"` // distinct advisories in CISA KEV
	Causes   []CauseInfo `json:"causes"`
}

// UnconfirmedResponse lists the unconfirmed findings for review, grouped
// by source package and cause (the running kernel: per host).
type UnconfirmedResponse struct {
	Items []UnconfirmedItemInfo `json:"items"`
}

// UnconfirmedItemInfo is one group of unconfirmed findings.
type UnconfirmedItemInfo struct {
	Ecosystem  string   `json:"ecosystem"`
	Source     string   `json:"source"`
	Cause      string   `json:"cause"`
	Kernel     bool     `json:"kernel,omitempty"`
	Host       string   `json:"host,omitempty"` // kernel items only
	Hosts      []string `json:"hosts"`
	Advisories []string `json:"advisories"`
	KEV        int      `json:"kev,omitempty"`
	Reasons    []string `json:"reasons"`
	// Links: the tracker pages of advisories to look up (in CISA KEV,
	// Debian rates them unimportant).
	Links []string `json:"links,omitempty"`
}

// AlertCount counts the open alerts: actions with priority P0 or P1 (ADR
// 0015), and the container alerts. P2 and P3 are routine updates.
type AlertCount struct {
	Open       int `json:"open"`
	P0         int `json:"p0"`
	P1         int `json:"p1"`
	Containers int `json:"containers"` // of Open, container alerts
	Hosts      int `json:"hosts"`      // active hosts with an alert
}

// ContainerAlertInfo is one container alert (level 1): what to do, where
// and why, without advisory IDs (ADR 0014); Search is what `provenum
// where` and the search page show its evidence for.
type ContainerAlertInfo struct {
	Priority   int      `json:"priority"`
	Title      string   `json:"title"`
	Host       string   `json:"host"`
	Container  string   `json:"container"`
	Image      string   `json:"image"`
	Why        []string `json:"why"`
	Advisories int      `json:"advisories"`
	KEV        int      `json:"kev"`
	Fixed      int      `json:"fixed"` // advisories with a fix in Debian
	Sources    []string `json:"sources"`
	Search     string   `json:"search"`
}

// containerAlerts turns the stored container alerts into level 1, and
// counts them into the alerts.
func containerAlerts(cs []actions.ContainerAlert, a *AlertCount) []ContainerAlertInfo {
	out := []ContainerAlertInfo{}
	for _, c := range cs {
		out = append(out, ContainerAlertInfo{Priority: c.Priority, Title: c.Title, Host: c.Host, Container: c.Container,
			Image: c.Image, Why: c.Why, Advisories: len(c.Advisories), KEV: c.KEV, Fixed: c.Fixed, Sources: c.Sources,
			Search: c.Search})
		a.Open++
		a.Containers++
		if c.Priority == 0 {
			a.P0++
		} else {
			a.P1++
		}
	}
	return out
}

// RoutineSummary is the routine updates at level 0: "12 hosts have
// pending updates → apt upgrade", how many then need a restart or reboot,
// and how many their package sources keep back.
type RoutineSummary struct {
	Line     string `json:"line"`
	Hosts    int    `json:"hosts"`
	Packages int    `json:"packages"`
	// After: of Hosts, those that need a restart or reboot afterwards.
	After   int `json:"after"`
	Restart int `json:"restart"`
	Reboot  int `json:"reboot"`
	// Sources: of Hosts, those whose package sources keep updates back,
	// by cause ("apt lists 9 days old").
	Sources []CauseHosts `json:"sources"`
	// Unknown: hosts whose pending updates are unknown (aptsources
	// failed), never counted as up to date.
	Unknown int `json:"unknown"`
}

// CauseHosts is one cause with its number of hosts.
type CauseHosts struct {
	Cause string `json:"cause"`
	Hosts int    `json:"hosts"`
}

// routineSummary turns the stored counts into level 0.
func routineSummary(c actions.RoutineCounts) RoutineSummary {
	r := RoutineSummary{Hosts: c.Hosts, Packages: c.Packages, After: c.After, Restart: c.Restart, Reboot: c.Reboot,
		Unknown: c.Unknown, Sources: []CauseHosts{}}
	for _, s := range c.Sources {
		r.Sources = append(r.Sources, CauseHosts{Cause: s.Cause, Hosts: s.Hosts})
	}
	switch c.Hosts {
	case 0:
		r.Line = "No pending updates"
	case 1:
		r.Line = "1 host has pending updates → apt upgrade"
	default:
		r.Line = fmt.Sprintf("%d hosts have pending updates → apt upgrade", c.Hosts)
	}
	if c.Unknown > 0 {
		r.Line += fmt.Sprintf(" (%d %s unknown)", c.Unknown, plural(c.Unknown, "host", "hosts"))
	}
	return r
}

// RoutineResponse is the routine updates at level 1: one line per host
// (ADR 0015).
type RoutineResponse struct {
	Hosts []RoutineHostInfo `json:"hosts"`
}

// RoutineHostInfo is one host's routine updates.
type RoutineHostInfo struct {
	Host string `json:"host"`
	// Line: "web-03 · 41 packages pending · then restart nginx.service".
	Line       string `json:"line"`
	Packages   int    `json:"packages"`
	Unknown    string `json:"unknown,omitempty"`
	Incomplete string `json:"incomplete,omitempty"`
	// First: what to do before apt upgrade ("refresh package lists"),
	// Sources why ("apt lists 9 days old").
	First   []string `json:"first,omitempty"`
	Sources []string `json:"sources,omitempty"`
	// Restart and Reboot: what follows.
	Restart        []string `json:"restart,omitempty"`
	RestartUnknown string   `json:"restart_unknown,omitempty"`
	Reboot         string   `json:"reboot,omitempty"`
}

// KEVWithoutFixInfo counts the known exploited vulnerabilities no action
// fixes, per source package. Level 0 names no single CVE (ADR 0014): the
// CVEs with CISA's texts are evidence (GET /api/v1/no-fix?raw=true).
type KEVWithoutFixInfo struct {
	Advisories int `json:"advisories"` // distinct CVEs
	Hosts      int `json:"hosts"`
	Ransomware int `json:"ransomware,omitempty"` // of them with known ransomware use
	// Packages: most hosts first.
	Packages []KEVPackage `json:"packages"`
}

// KEVPackage is one source package with known exploited vulnerabilities no
// action fixes.
type KEVPackage struct {
	Package    string   `json:"package"` // source package and release, e.g. "openssl (Debian bookworm)"
	Advisories int      `json:"advisories"`
	Ransomware int      `json:"ransomware,omitempty"`
	Hosts      []string `json:"hosts"`
	Why        []string `json:"why"` // why no action fixes them, e.g. "no fix in Debian yet"
}

// kevWithoutFix counts the KEV entries no action fixes per source package.
func kevWithoutFix(ks []actions.KEVOpen) KEVWithoutFixInfo {
	out := KEVWithoutFixInfo{Advisories: len(ks), Packages: []KEVPackage{}}
	hosts := map[string]bool{}
	byPkg := map[string]*KEVPackage{}
	for _, k := range ks {
		if k.Entry.Ransomware {
			out.Ransomware++
		}
		for _, h := range k.Hosts {
			hosts[h] = true
		}
		for _, src := range k.Sources {
			p := byPkg[src]
			if p == nil {
				p = &KEVPackage{Package: src}
				byPkg[src] = p
			}
			p.Advisories++
			if k.Entry.Ransomware {
				p.Ransomware++
			}
			for _, h := range k.Hosts {
				if !slices.Contains(p.Hosts, h) {
					p.Hosts = append(p.Hosts, h)
				}
			}
			for _, w := range k.Why {
				if !slices.Contains(p.Why, w) {
					p.Why = append(p.Why, w)
				}
			}
		}
	}
	out.Hosts = len(hosts)
	for _, p := range byPkg {
		slices.Sort(p.Hosts)
		slices.Sort(p.Why)
		out.Packages = append(out.Packages, *p)
	}
	slices.SortFunc(out.Packages, func(a, b KEVPackage) int {
		return cmp.Or(cmp.Compare(len(b.Hosts), len(a.Hosts)), cmp.Compare(b.Advisories, a.Advisories), strings.Compare(a.Package, b.Package))
	})
	return out
}

// KEVEvidence is a known exploited vulnerability no action fixes, with
// CISA's texts (what to do about it): level 3, in the raw "No fix yet".
type KEVEvidence struct {
	CVE     string   `json:"cve"`
	KEV     KEVInfo  `json:"kev"`
	Hosts   []string `json:"hosts"`
	Sources []string `json:"sources"`
	Why     []string `json:"why"`
}

// NotInstallableInfo counts published fixes that are not installable on
// hosts where no apt-sources action covers them, by cause.
type NotInstallableInfo struct {
	Findings int         `json:"findings"`
	Hosts    int         `json:"hosts"`
	Causes   []CauseInfo `json:"causes"`
}

// CauseInfo is one cause of NotInstallableInfo.
type CauseInfo struct {
	Cause    string `json:"cause"`
	Findings int    `json:"findings"`
	Hosts    int    `json:"hosts"`
}

// HostGaps is what is not known about a host (principle 8), in short and
// plain words ("Usage data incomplete, collector needs root"); the
// technical details are in the host detail.
type HostGaps struct {
	Host string   `json:"host"`
	Gaps []string `json:"gaps"`
}

// SupportEndingInfo is an OS release whose security support ends within
// 90 days, with its hosts.
type SupportEndingInfo struct {
	OS     string   `json:"os"` // e.g. "Debian 12"
	Ends   string   `json:"ends"`
	Hosts  []string `json:"hosts"`
	Reason string   `json:"reason"`
}

// PackageSupportInfo is a source package of a release whose Debian
// security support ended or ends soon, with its hosts and its open
// advisories there.
type PackageSupportInfo struct {
	Ecosystem   string   `json:"ecosystem"`
	Source      string   `json:"source"`
	Ends        string   `json:"ends,omitempty"` // absent: Debian's list does not say
	LastVersion string   `json:"last_version,omitempty"`
	Details     string   `json:"details,omitempty"`
	Hosts       []string `json:"hosts"`
	Advisories  int      `json:"advisories"` // open ones (ADR 0014: counts)
	KEV         int      `json:"kev,omitempty"`
}

func packageSupport(items []actions.SupportItem) []PackageSupportInfo {
	out := make([]PackageSupportInfo, 0, len(items))
	for _, it := range items {
		out = append(out, PackageSupportInfo{Ecosystem: it.Ecosystem, Source: it.Source, Ends: it.Ends, LastVersion: it.LastVersion,
			Details: it.Details, Hosts: it.Hosts, Advisories: len(it.Advisories), KEV: it.KEV})
	}
	return out
}

// FeedFreshness is a feed's state as the summary shows it.
type FeedFreshness struct {
	Name        string     `json:"name"`
	Title       string     `json:"title"`
	State       string     `json:"state"` // ok, stale, no data
	LastSuccess *time.Time `json:"last_success,omitempty"`
	// LastError is set while the latest attempt failed.
	LastError string `json:"last_error,omitempty"`
}

// NoFixResponse lists the advisories without a fix in the
// distribution: one line per source package, and for the running kernel
// one line per host and kernel (ADR 0010). Counts by default; with
// ?raw=true also the advisory IDs and the known exploited vulnerabilities
// no action fixes, with CISA's texts (level 3, ADR 0014).
type NoFixResponse struct {
	Items []NoFixItemInfo `json:"items"`
	KEV   []KEVEvidence   `json:"kev_without_fix,omitempty"`
}

// NoFixItemInfo is one line of "No fix yet".
type NoFixItemInfo struct {
	Ecosystem string `json:"ecosystem"`
	Source    string `json:"source"`
	Kernel    bool   `json:"kernel,omitempty"`
	// Host and Installed: kernel lines only.
	Host       string   `json:"host,omitempty"`
	Installed  string   `json:"installed,omitempty"`
	Hosts      []string `json:"hosts"`
	Advisories int      `json:"advisories"`
	// AdvisoryIDs: with ?raw=true only.
	AdvisoryIDs []string `json:"advisory_ids,omitempty"`
	KEV         int      `json:"kev,omitempty"`
	// Unimportant: Debian urgency unimportant, never an action without a
	// fix (ADR 0010).
	Unimportant int `json:"unimportant,omitempty"`
}

// summaryInput reads the active hosts, their assets and match states
// without what the hosts need apart from their findings: what the summary
// shows live besides the stored overview.
func (s *Server) summaryInput(r *http.Request) (actions.Input, error) {
	in := actions.Input{Now: s.now().UTC().Truncate(time.Second), Hosts: map[string]store.Host{}}
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		return in, err
	}
	for _, h := range hosts {
		if h.ArchivedAt.IsZero() {
			in.Hosts[h.ID] = h
		}
	}
	if in.Assets, err = s.store.ListAssets(r.Context()); err != nil {
		return in, err
	}
	in.States, err = s.store.MatchStatesBrief(r.Context())
	return in, err
}

func (s *Server) getSummary(w http.ResponseWriter, r *http.Request) {
	in, err := s.summaryInput(r)
	if err != nil {
		s.internalError(w, "summary failed", err)
		return
	}
	// The overview the action service stored (ADR 0013): the summary
	// never reads the findings.
	stored, at, _, err := actions.LoadOverview(r.Context(), s.store, false)
	if err != nil {
		s.internalError(w, "summary failed", err)
		return
	}
	o := stored.Overview
	resp := SummaryResponse{GeneratedAt: in.Now, Hosts: len(in.Hosts), KEV: kevWithoutFix(o.KEV),
		Gaps: []HostGaps{}, SupportEnding: []SupportEndingInfo{},
		NotInstallable: NotInstallableInfo{Findings: o.NotInstallable.Findings, Hosts: o.NotInstallable.Hosts, Causes: []CauseInfo{}}}
	if !at.IsZero() {
		resp.OverviewAt = &at
	}
	c := stored.Actions
	resp.Alerts = AlertCount{Open: c.ByPriority[0] + c.ByPriority[1], P0: c.ByPriority[0], P1: c.ByPriority[1],
		Hosts: max(c.AlertHosts, stored.AlertHosts)}
	resp.ContainerAlerts = containerAlerts(o.Containers, &resp.Alerts)
	resp.Routine = routineSummary(stored.RoutineCounts)
	resp.Watched = watchedCount(o.Watched)

	for _, c := range o.NotInstallable.Causes {
		resp.NotInstallable.Causes = append(resp.NotInstallable.Causes, CauseInfo(c))
	}
	if resp.Gaps, err = s.hostGaps(r, in); err != nil {
		s.internalError(w, "coverage failed", err)
		return
	}
	resp.SupportEnding = supportEnding(in)
	resp.SecuritySupportEnded, resp.SecuritySupportEnding = packageSupport(o.SupportEnded), packageSupport(o.SupportEnding)
	if s.feeds != nil {
		sts, err := s.feeds.Status(r.Context())
		if err != nil {
			s.internalError(w, "feed status failed", err)
			return
		}
		resp.Feeds = feedFreshness(sts)
	}
	resp.Unconfirmed = UnconfirmedCounts{Findings: o.Unconfirmed.Findings, Hosts: o.Unconfirmed.Hosts, KEV: o.Unconfirmed.KEV, Causes: []CauseInfo{}}
	for _, c := range o.Unconfirmed.Causes {
		resp.Unconfirmed.Causes = append(resp.Unconfirmed.Causes, CauseInfo(c))
	}
	resp.Sentence = summarySentence(resp)
	writeJSON(w, http.StatusOK, resp)
}

// getWatchlist is GET /api/v1/watchlist, the old name of "No fix yet":
// kept for one release with a deprecation note (ADR 0015); then it
// returns the operator's watchlist.
func (s *Server) getWatchlist(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Deprecation", "true")
	w.Header().Set("Link", `</api/v1/no-fix>; rel="successor-version"`)
	s.getNoFix(w, r)
}

// getNoFix lists the advisories without a fix in the distribution ("No
// fix yet", ADR 0015).
func (s *Server) getNoFix(w http.ResponseWriter, r *http.Request) {
	stored, _, _, err := actions.LoadOverview(r.Context(), s.store, true)
	o := stored.Overview
	if err != nil {
		s.internalError(w, "no-fix list failed", err)
		return
	}
	raw := r.URL.Query().Get("raw") == "true"
	resp := NoFixResponse{Items: make([]NoFixItemInfo, 0, len(o.NoFix))}
	for _, wi := range o.NoFix {
		it := NoFixItemInfo{Ecosystem: wi.Ecosystem, Source: wi.Source, Kernel: wi.Kernel, Host: wi.Host, Installed: wi.Installed,
			Hosts: wi.Hosts, Advisories: len(wi.Advisories), KEV: wi.KEV, Unimportant: wi.Unimportant}
		if raw {
			it.AdvisoryIDs = wi.Advisories
		}
		resp.Items = append(resp.Items, it)
	}
	if raw {
		resp.KEV = []KEVEvidence{}
		for _, k := range o.KEV {
			resp.KEV = append(resp.KEV, KEVEvidence{CVE: k.Entry.CVE, KEV: *kevInfo(k.Entry), Hosts: k.Hosts, Sources: k.Sources, Why: k.Why})
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// getRoutine lists the routine updates, one line per host (level 1).
func (s *Server) getRoutine(w http.ResponseWriter, r *http.Request) {
	stored, _, _, err := actions.LoadOverview(r.Context(), s.store, true)
	if err != nil {
		s.internalError(w, "routine updates failed", err)
		return
	}
	resp := RoutineResponse{Hosts: make([]RoutineHostInfo, 0, len(stored.Routine))}
	for _, h := range stored.Routine {
		resp.Hosts = append(resp.Hosts, RoutineHostInfo{Host: h.Host, Line: actions.RoutineLine(h), Packages: h.Packages,
			Unknown: h.Unknown, Incomplete: h.Incomplete, First: h.First, Sources: h.Sources, Restart: h.Restart,
			RestartUnknown: h.RestartUnknown, Reboot: h.Reboot})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getUnconfirmed(w http.ResponseWriter, r *http.Request) {
	stored, _, _, err := actions.LoadOverview(r.Context(), s.store, true)
	o := stored.Overview
	if err != nil {
		s.internalError(w, "unconfirmed failed", err)
		return
	}
	resp := UnconfirmedResponse{Items: make([]UnconfirmedItemInfo, 0, len(o.Unconfirmed.Items))}
	for _, it := range o.Unconfirmed.Items {
		resp.Items = append(resp.Items, UnconfirmedItemInfo(it))
	}
	writeJSON(w, http.StatusOK, resp)
}

// hostGaps lists per active host what is not known, in short (level 0);
// the details are in the host detail (GET /api/v1/hosts/{name}).
func (s *Server) hostGaps(r *http.Request, in actions.Input) ([]HostGaps, error) {
	last, err := s.store.LastScans(r.Context())
	if err != nil {
		return nil, err
	}
	coverage, err := s.store.ListCoverage(r.Context())
	if err != nil {
		return nil, err
	}
	out := []HostGaps{}
	for id, h := range in.Hosts {
		var run *store.ScanRun
		if r, ok := last[id]; ok {
			run = &r
		}
		var asset *store.Asset
		if a, ok := in.Assets[id]; ok {
			asset = &a
		}
		if gaps := shortGaps(s.gapsOf(in.Now, run, asset, coverage[id], in.States[id])); len(gaps) > 0 {
			out = append(out, HostGaps{Host: h.Name, Gaps: gaps})
		}
	}
	slices.SortFunc(out, func(a, b HostGaps) int { return strings.Compare(a.Host, b.Host) })
	return out, nil
}

func withError(what, err string) string {
	if err == "" {
		return what
	}
	return what + ": " + err
}

func utc(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }

// supportEnding groups the hosts whose OS release's support ends soon;
// ended support is an os-migration action.
func supportEnding(in actions.Input) []SupportEndingInfo {
	byOS := map[string]*SupportEndingInfo{}
	for id, st := range in.States {
		h, ok := in.Hosts[id]
		if !ok || st.OSSupport.Status != store.SupportEnding {
			continue
		}
		name := st.OSSupport.Product + " " + st.OSSupport.Cycle
		if st.OSSupport.Product != "" {
			name = strings.ToUpper(name[:1]) + name[1:] // debian 12 → Debian 12
		}
		e := byOS[name]
		if e == nil {
			e = &SupportEndingInfo{OS: name, Ends: st.OSSupport.Ends, Reason: st.OSSupport.Reason}
			byOS[name] = e
		}
		e.Hosts = append(e.Hosts, h.Name)
	}
	out := []SupportEndingInfo{}
	for _, e := range byOS {
		slices.Sort(e.Hosts)
		out = append(out, *e)
	}
	slices.SortFunc(out, func(a, b SupportEndingInfo) int { return strings.Compare(a.Ends+a.OS, b.Ends+b.OS) })
	return out
}

func feedFreshness(sts []feeds.Status) []FeedFreshness {
	out := make([]FeedFreshness, 0, len(sts))
	for _, st := range sts {
		f := FeedFreshness{Name: st.Source.Name, Title: st.Source.Title, State: st.State, LastSuccess: optTime(st.LastSuccess)}
		if st.Failing() {
			f.LastError = st.LastError
		}
		out = append(out, f)
	}
	return out
}

// summarySentence says in one sentence what the summary shows, e.g.
// "3 hosts: 2 alerts (1 P0, 1 P1, 1 for a container) on 2 hosts; routine updates on 3 hosts;
// 1 known exploited vulnerability without a fix to install; feed data
// current."
func summarySentence(s SummaryResponse) string {
	var parts []string
	head := fmt.Sprintf("%d %s: ", s.Hosts, plural(s.Hosts, "host", "hosts"))
	if s.Alerts.Open == 0 {
		head += "no alerts"
	} else {
		var ps []string
		for i, n := range []int{s.Alerts.P0, s.Alerts.P1} {
			if n > 0 {
				ps = append(ps, fmt.Sprintf("%d P%d", n, i))
			}
		}
		// Container alerts count in the alerts and are named in the
		// brackets, as they are not actions (ROADMAP M3b).
		if n := s.Alerts.Containers; n > 0 {
			ps = append(ps, fmt.Sprintf("%d for %s", n, plural(n, "a container", "containers")))
		}
		head += fmt.Sprintf("%d %s (%s) on %d %s", s.Alerts.Open, plural(s.Alerts.Open, "alert", "alerts"),
			strings.Join(ps, ", "), s.Alerts.Hosts, plural(s.Alerts.Hosts, "host", "hosts"))
	}
	parts = append(parts, head)
	if n := s.Watched.WithoutAction; n > 0 {
		parts = append(parts, fmt.Sprintf("%d watched %s without an action", n, plural(n, "item", "items")))
	}
	if s.Routine.Hosts > 0 {
		parts = append(parts, fmt.Sprintf("routine updates on %d %s", s.Routine.Hosts, plural(s.Routine.Hosts, "host", "hosts")))
	}
	if n := s.KEV.Advisories; n > 0 {
		parts = append(parts, fmt.Sprintf("%d known exploited %s without a fix to install", n, plural(n, "vulnerability", "vulnerabilities")))
	}
	if n := s.NotInstallable.Findings; n > 0 {
		parts = append(parts, fmt.Sprintf("%d published %s not installable", n, plural(n, "fix", "fixes")))
	}
	if n := s.Unconfirmed.Findings; n > 0 {
		u := fmt.Sprintf("%d %s unconfirmed", n, plural(n, "finding", "findings"))
		if s.Unconfirmed.KEV > 0 {
			u += fmt.Sprintf(" (%d in CISA KEV)", s.Unconfirmed.KEV)
		}
		parts = append(parts, u+", to review")
	}
	if n := len(s.Gaps); n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s with coverage gaps", n, plural(n, "host", "hosts")))
	}
	for _, e := range s.SupportEnding {
		parts = append(parts, fmt.Sprintf("support for %s ends %s (%d %s)", e.OS, e.Ends, len(e.Hosts), plural(len(e.Hosts), "host", "hosts")))
	}
	if n := len(s.SecuritySupportEnded); n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s without Debian security support", n, plural(n, "package", "packages")))
	}
	for _, e := range s.SecuritySupportEnding {
		parts = append(parts, fmt.Sprintf("Debian security support for %s ends %s (%d %s)", e.Source, e.Ends, len(e.Hosts),
			plural(len(e.Hosts), "host", "hosts")))
	}
	if s.Feeds != nil {
		var bad []string
		for _, f := range s.Feeds {
			if f.State != feeds.StateOK || f.LastError != "" {
				bad = append(bad, f.Title+" "+feedProblem(f))
			}
		}
		if len(bad) == 0 {
			parts = append(parts, "feed data current")
		} else {
			parts = append(parts, "feed data: "+strings.Join(bad, ", "))
		}
	}
	return strings.Join(parts, "; ") + "."
}

func feedProblem(f FeedFreshness) string {
	switch f.State {
	case feeds.StateNoData:
		return "not imported yet"
	case feeds.StateStale:
		return "stale"
	}
	return "failing"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
