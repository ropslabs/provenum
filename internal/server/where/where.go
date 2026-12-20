package where

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/declared"
	"github.com/ropslabs/provenum/internal/server/imageref"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// What a match is.
const (
	WhatPackage = "package"
	WhatImage   = "image"
	WhatUnit    = "unit"
	WhatProcess = "process"
	// WhatDeclared: a version a container's image declares (PHP_VERSION,
	// the OCI version label): known, not confirmed by the distributor.
	WhatDeclared = "declared"
)

// Use states.
const (
	UseYes     = "yes"
	UseNo      = "no"
	UseUnknown = "unknown"
)

// The state of a CVE on a host or in a container (ADR 0015, section 2).
// "package not installed" is not a state of a match: those hosts are
// counted in Result.NotInstalled.
const (
	StateFixInstallable    = "affected, fix installable"
	StateFixNotInstallable = "affected, fix not installable"
	// StateFixImage: a container's package is affected and Debian has
	// fixed it: pulling or rebuilding the image brings the fix. Whether a
	// newer image exists is not known before ROADMAP M5.
	StateFixImage = "affected, fixed in Debian: pull or rebuild the image"
	// StateFixImageUbuntu is StateFixImage in an Ubuntu container.
	StateFixImageUbuntu = "affected, fixed in Ubuntu: pull or rebuild the image"
	StateNoFix          = "affected, no fix yet"
	StateFixed          = "fixed"
	StateRestartNeeded  = "fixed, restart needed"
	StateRebootNeeded   = "fixed, reboot needed"
	StateNotAffected    = "not affected per Debian"
	StateUnconfirmed    = "unconfirmed"
	StateUnknown        = "unknown"
	// StateNotDebian: every installed package of the source is from
	// another repository (PGDG, nginx.org, …): Debian's data does not
	// apply, not assessed.
	StateNotDebian = "not from Debian"
	// StateBackports: every installed package of the source is from
	// Debian's backports, which neither the release's data nor Debian's
	// security support covers: not assessed.
	StateBackports = "Debian backports"
	// StateNotUbuntu and StateUbuntuBackports are StateNotDebian and
	// StateBackports on an Ubuntu host (ADR 0012).
	StateNotUbuntu       = "not from Ubuntu"
	StateUbuntuBackports = "Ubuntu backports"
)

// Result is the answer to a search.
type Result struct {
	Query   string   `json:"query"`
	Kind    string   `json:"kind"` // cve, name, image
	Version string   `json:"version,omitempty"`
	CVE     *CVEInfo `json:"cve,omitempty"`
	// Answer: for a CVE, whether action is needed, counted per host and
	// container.
	Answer *Answer `json:"answer,omitempty"`
	// Range: for a name with a version range, where the version is in it,
	// counted per host and container.
	Range *RangeAnswer `json:"range,omitempty"`
	// Matches: per host, then its containers, in host name order.
	Matches []Match `json:"matches"`
	// Hosts is how many active hosts were searched.
	Hosts int `json:"hosts"`
	// NotInstalled counts the hosts whose current inventory has no match:
	// for a CVE, none of its packages is installed.
	NotInstalled int `json:"not_installed"`
	// Unknown: hosts (and containers) where it cannot be told, by reason.
	Unknown []UnknownGroup `json:"unknown"`
	// Declared: for a CVE, the versions containers' images declare for the
	// CVE's software (the php image's PHP for a CVE in php8.2), per
	// product. Not assessed and not counted in the answer: shown so that
	// no second search is needed.
	Declared []DeclaredGroup `json:"declared,omitempty"`
	// Limits say what the search cannot see.
	Limits []string `json:"limits"`
}

// DeclaredGroup holds the containers whose images declare a version of
// one product.
type DeclaredGroup struct {
	Product string `json:"product"` // php, node, java, … (declared.Decl)
	Name    string `json:"name"`    // for people: PHP, Node.js, Java
	// Sources: the CVE's source packages the product stands for; From:
	// the distributions whose data names them (Debian, Ubuntu).
	Sources []string `json:"sources"`
	From    []string `json:"from"`
	Matches []Match  `json:"matches"`
}

// Match is one thing found on a host or in one of its containers.
type Match struct {
	Host      string `json:"host"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"` // the container's image
	What      string `json:"what"`            // package, image, unit, process
	// Name: the source package (its installed binary packages that
	// matched are in Packages, and Version is its installed source
	// version), the image reference, unit or process name.
	Name     string    `json:"name"`
	Version  string    `json:"version,omitempty"`
	Source   string    `json:"source,omitempty"`
	Packages []Package `json:"packages,omitempty"`
	// Distribution: the distribution of the host or container a package
	// match is in (Debian, Ubuntu), what a package without an origin is
	// from; absent when Provenum does not match it.
	Distribution string `json:"distribution,omitempty"`
	// Compare is the installed version against the searched one: <, =, >.
	Compare string `json:"compare,omitempty"`
	// InRange: for a version range, whether the version is in it; absent
	// when the match has no version that can be compared.
	InRange *bool `json:"in_range,omitempty"`
	// Basis says where a declared version comes from and what it is not.
	Basis string `json:"basis,omitempty"`
	// InUse: yes, no or unknown; UsedBy who uses it, UseNote why unknown or
	// what "in use" means here.
	InUse   string   `json:"in_use"`
	UsedBy  []string `json:"used_by,omitempty"`
	UseNote string   `json:"use_note,omitempty"`
	// Fix: the open advisories of a package's source and whether a fix
	// is installable ("2 open advisories (1 in CISA KEV): fix installable
	// for 2").
	Fix string `json:"fix,omitempty"`
	// State and Detail: for a CVE, its state here and why.
	State  string `json:"state,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Mitigate: affected, no fix yet, and the CVE is in CISA KEV or the
	// finding on the watchlist: act without a fix (Detail says why).
	Mitigate bool `json:"mitigate,omitempty"`
	// Actions: the open actions that do what Fix or State says can be
	// done, each with the phrase it belongs to.
	Actions []ActionLink `json:"actions,omitempty"`
}

// Package is an installed binary package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Origin is the repository of a package not from Debian ("nginx",
	// "apt.postgresql.org"), with how it was told; empty for Debian's.
	Origin      string `json:"origin,omitempty"`
	OriginBasis string `json:"origin_basis,omitempty"`
	// OriginKind is "other" (another repository) or "backports" (Debian's
	// backports, no security support).
	OriginKind string `json:"origin_kind,omitempty"`
}

// UnknownGroup is a reason, and the hosts (or "host/container") it
// applies to.
type UnknownGroup struct {
	Reason string   `json:"reason"`
	Where  []string `json:"where"`
}

// CVEInfo is what the feeds say about a searched CVE.
type CVEInfo struct {
	ID   string    `json:"id"`
	KEV  *KEVInfo  `json:"kev,omitempty"`
	EPSS *EPSSInfo `json:"epss,omitempty"`
	// Debian: the tracker's rows for it; none when the tracker does not
	// list the CVE.
	Debian []DebianRow `json:"debian"`
	// Ubuntu: Canonical's rows for it, standard archive and Ubuntu Pro;
	// none when Canonical's data does not list it (the kernel apart).
	Ubuntu []UbuntuRow `json:"ubuntu"`
	// UbuntuKernel: the releases whose Ubuntu kernel Canonical lists for it.
	UbuntuKernel []string `json:"ubuntu_kernel,omitempty"`
	// NotListed: for each distribution of the active hosts (both without
	// hosts) whose data does not list the CVE, saying so: "Debian's
	// tracker does not list it", "Canonical's data does not list it".
	NotListed []string `json:"not_listed"`
}

// KEVInfo is the CVE's CISA KEV entry.
type KEVInfo struct {
	DateAdded  string `json:"date_added"`
	Ransomware bool   `json:"ransomware"`
	Name       string `json:"name,omitempty"`
}

// EPSSInfo is the CVE's EPSS score.
type EPSSInfo struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// UbuntuRow is one row of Canonical's data for the CVE.
type UbuntuRow struct {
	Release      string `json:"release"` // VERSION_ID, 24.04
	Source       string `json:"source"`
	Pro          bool   `json:"pro,omitempty"`           // Ubuntu Pro (ESM)
	FixedVersion string `json:"fixed_version,omitempty"` // "" while unfixed
	Priority     string `json:"priority,omitempty"`
}

// DebianRow is one tracker row of the CVE.
type DebianRow struct {
	Release      string `json:"release"`
	Source       string `json:"source"`
	Status       string `json:"status"` // resolved, open, undetermined
	FixedVersion string `json:"fixed_version,omitempty"`
	Urgency      string `json:"urgency,omitempty"`
}

// Limits of every search (ADR 0015, section 2).
var (
	limitCopied = "Libraries copied into an application (a log4j-core-*.jar) are not seen: the search finds the image or the process by name only."
	limitOrigin = "A package from another repository (PGDG, nginx.org, packages.sury.org) is told by its version: a marker such as " +
		"pgdg or ~bookworm, or newer than Debian's. One with neither is taken as Debian's."
	limitContainers = "Container packages are matched for Debian-based images; their use inside the container is not recorded, " +
		"and no action is created for them yet (ROADMAP M3b): a fix in Debian comes with pulling or rebuilding the image; " +
		"a running container with a finding in CISA KEV or on the watchlist is an alert on the summary."
	limitDeclared = "Software an image builds from source or installs from its own repository (the php image's PHP, the node " +
		"image's Node.js) is known by the version the image declares (PHP_VERSION, the OCI version label): not confirmed by the " +
		"distributor, and no advisory is matched against it. An image that declares nothing shows no version."
	limitDeclaredCVE = "Software an image builds from source or installs from its own repository (the php image's PHP) is not " +
		"matched against CVEs: the versions images declare for the CVE's software are listed, not assessed; Debian's fixed " +
		"versions are for Debian's packages, not for upstream's."
)

// Reasons for unknown.
const (
	reasonNeverScanned   = "never scanned"
	reasonNoPackages     = "no package list yet (dpkg has not succeeded)"
	reasonContainerPkgs  = "container packages not collected"
	reasonContainerUsage = "use inside containers is not recorded"
	// reasonKernelNotRecorded: matched before the running kernel was
	// recorded; the server matches every host again at start.
	reasonKernelNotRecorded = "running kernel not recorded yet"
	noteNotInUse            = "not in use by a running process"
)

// host is what the search knows about one active host.
type host struct {
	store.Host
	asset   *store.Asset
	state   *store.MatchState
	dpkg    store.Coverage
	known   bool   // its package list can be searched
	unknown string // why not, or why "not installed" cannot be said
	stale   string // the package list is from an earlier scan
}

// Search runs q over the active hosts.
func Search(ctx context.Context, st store.Store, q Query, text string) (Result, error) {
	hosts, err := loadHosts(ctx, st)
	if err != nil {
		return Result{}, err
	}
	r := Result{Query: strings.TrimSpace(text), Kind: q.Kind, Version: q.Version, Hosts: len(hosts), Matches: []Match{},
		Unknown: []UnknownGroup{}}
	s := &search{st: st, q: q, hosts: hosts, res: &r, unknown: map[string][]string{}}
	switch q.Kind {
	case KindCVE:
		err = s.cve(ctx)
		r.Limits = []string{limitOrigin, limitContainers, limitDeclaredCVE, limitCopied}
	default:
		err = s.names(ctx)
		r.Limits = []string{limitOrigin, limitContainers, limitDeclared, limitCopied}
	}
	if err != nil {
		return Result{}, err
	}
	byName := map[string]int{}
	for i, h := range hosts {
		byName[h.Name] = i
	}
	slices.SortStableFunc(r.Matches, func(a, b Match) int {
		return cmp.Or(cmp.Compare(byName[a.Host], byName[b.Host]), cmp.Compare(a.Container, b.Container))
	})
	for _, reason := range slices.Sorted(maps.Keys(s.unknown)) {
		r.Unknown = append(r.Unknown, UnknownGroup{Reason: reason, Where: s.unknown[reason]})
	}
	if q.Kind == KindCVE {
		r.Answer = answer(&r)
	}
	if q.Ranged() {
		r.Range = rangeAnswer(&r)
	}
	return r, nil
}

func loadHosts(ctx context.Context, st store.Store) ([]*host, error) {
	all, err := st.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	assets, err := st.ListAssets(ctx)
	if err != nil {
		return nil, err
	}
	states, err := st.MatchStatesBrief(ctx)
	if err != nil {
		return nil, err
	}
	cov, err := st.ListCoverage(ctx)
	if err != nil {
		return nil, err
	}
	var out []*host
	for _, h := range all {
		if !h.ArchivedAt.IsZero() {
			continue
		}
		x := &host{Host: h}
		if a, ok := assets[h.ID]; ok {
			x.asset = &a
		}
		if m, ok := states[h.ID]; ok {
			x.state = &m
		}
		for _, c := range cov[h.ID] {
			if c.Collector == "dpkg" {
				x.dpkg = c
			}
		}
		switch {
		case x.asset == nil:
			x.unknown = reasonNeverScanned
		case x.dpkg.LastSuccess.IsZero():
			x.unknown = reasonNoPackages
		case x.state != nil && x.state.Status == store.MatchNoInventory && len(x.state.Gaps) > 0:
			x.unknown = x.state.Gaps[0].Detail // package list of an earlier OS release
		default:
			x.known = true
			if x.dpkg.Status != "ok" {
				x.stale = "package list from " + x.dpkg.LastSuccess.UTC().Format(time.DateTime) + " UTC (dpkg failed since)"
			}
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b *host) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

type search struct {
	st      store.Store
	q       Query
	hosts   []*host
	res     *Result
	unknown map[string][]string // reason -> hosts or host/container
	acts    *actionIndex        // loaded when a match can link an action
	watch   *actions.Watchlist  // for a CVE: the operator's watchlist
	orig    originIndex         // for a CVE: packages not from Debian
	// releases tell which containers are assessed (loaded on first use).
	releases *match.ContainerReleases
}

// containerRelease returns a container's distribution and release, or why
// it is not assessed (match.ContainerReleases).
func (s *search) containerRelease(ctx context.Context, w store.Workload) (match.Distro, string, string) {
	if s.releases == nil {
		var eol []store.EOLRelease
		if rows, err := s.st.EOLReleases(ctx, "debian"); err == nil {
			eol = rows
		}
		states, err := s.st.FeedStates(ctx)
		if err != nil {
			states = nil
		}
		r := match.NewContainerReleases(eol, states)
		s.releases = &r
	}
	return s.releases.Of(w)
}

func (s *search) addUnknown(reason, where string) {
	if !slices.Contains(s.unknown[reason], where) {
		s.unknown[reason] = append(s.unknown[reason], where)
	}
}

// containers returns the containers of the active hosts by workload ID.
func (s *search) containers(ctx context.Context) (map[int64]store.HostWorkload, error) {
	ws, err := s.st.WhereWorkloads(ctx, store.WorkloadContainer, nil, false)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]store.HostWorkload, len(ws))
	for _, w := range ws {
		out[w.ID] = w
	}
	return out, nil
}

func (s *search) hostByID() map[string]*host {
	out := make(map[string]*host, len(s.hosts))
	for _, h := range s.hosts {
		out[h.ID] = h
	}
	return out
}

// names searches packages, images, units and processes by name, or
// images by reference (KindImage).
func (s *search) names(ctx context.Context) error {
	byID := s.hostByID()
	containers, err := s.containers(ctx)
	if err != nil {
		return err
	}
	found := map[string]bool{} // host IDs with a match
	if s.q.Kind == KindName {
		if err := s.packages(ctx, byID, containers, found); err != nil {
			return err
		}
		if err := s.units(ctx, byID, found); err != nil {
			return err
		}
		if err := s.processes(ctx, byID, found); err != nil {
			return err
		}
	}
	declaredIn := map[int64]bool{}
	if s.q.Kind == KindName {
		if declaredIn, err = s.declared(ctx, byID, containers, found); err != nil {
			return err
		}
	}
	s.images(byID, containers, found, declaredIn)

	for _, h := range s.hosts {
		switch {
		case found[h.ID]:
		case !h.known:
			s.addUnknown(h.unknown, h.Name)
		case h.stale != "":
			s.addUnknown(h.stale, h.Name)
		default:
			s.res.NotInstalled++
		}
	}
	// Containers whose packages are unknown could hold the package.
	if s.q.Kind == KindName {
		for _, c := range containers {
			h := byID[c.HostID]
			if h == nil || c.InventoryStatus == "ok" {
				continue
			}
			reason := reasonContainerPkgs
			if c.InventoryError != "" {
				reason += ": " + c.InventoryError
			}
			s.addUnknown(reason, h.Name+"/"+c.Name)
		}
	}
	return nil
}

func (s *search) packages(ctx context.Context, byID map[string]*host, containers map[int64]store.HostWorkload, found map[string]bool) error {
	term := strings.ToLower(s.q.Term)
	all, err := s.st.WhereComponents(ctx, store.ComponentQuery{Name: term, Glob: s.q.Glob, Versioned: !s.q.Glob})
	if err != nil {
		return err
	}
	pm := packageMatcher(term, s.q.Glob)
	var comps []store.HostComponent
	var names, sources []string
	for _, c := range all {
		if !match.InstalledState(c.Status) || !pm(c.Name) && !pm(c.SourceName) {
			continue
		}
		comps = append(comps, c)
		names = append(names, c.Name)
		sources = append(sources, match.AdvisorySource(c.SourceName))
	}
	slices.Sort(names)
	slices.Sort(sources)
	names = slices.Compact(names)
	users, err := s.st.WherePackageUsers(ctx, names)
	if err != nil {
		return err
	}
	origins, err := s.origins(ctx, names)
	if err != nil {
		return err
	}
	open, err := s.st.WhereOpenFindingBriefs(ctx, slices.Compact(sources))
	if err != nil {
		return err
	}
	kev, err := s.kevOf(ctx, open)
	if err != nil {
		return err
	}
	fixes := fixSummaries(open, kev)
	// One match per host or container and source package, naming the
	// binary packages that matched.
	type groupKey struct {
		host   string
		scope  int64
		source string
	}
	groups := map[groupKey][]store.HostComponent{}
	var keys []groupKey
	for _, c := range comps {
		k := groupKey{c.HostID, c.Scope, c.SourceName}
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], c)
	}
	for _, k := range keys {
		cs := groups[k]
		h := byID[k.host]
		if h == nil {
			continue
		}
		m := Match{Host: h.Name, What: WhatPackage, Name: k.source, Source: k.source, Version: sourceVersions(cs), Distribution: distroName(h)}
		var bins []string
		for _, c := range cs {
			bins = append(bins, c.Name)
			m.Packages = append(m.Packages, origins.pkg(c))
		}
		if s.q.Ranged() {
			if in, ok := debianInRange(cs[0].SourceVersion, s.q.Bounds); ok {
				m.InRange = &in
			}
		} else {
			m.Compare = compareVersion(cs[0].SourceVersion, s.q.Version)
		}
		if k.scope == 0 {
			if !h.known {
				continue // a package list of an earlier OS release
			}
			var us []store.PackageUser
			for _, b := range bins {
				us = append(us, users[h.ID][b]...)
			}
			s.hostUse(&m, h, dedupUsers(us))
			sum := fixes[scopeKey(h.ID, 0, match.AdvisorySource(k.source))]
			m.Fix = hostFix(h, sum)
			if why, _, _ := notOwn(hostDistro(h), m.Packages); why != "" && sum == nil {
				m.Fix = why
			} else if h.state != nil && h.state.Status == store.MatchMatched {
				if m.Actions, err = s.fixLinks(ctx, h.ID, sum); err != nil {
					return err
				}
			}
			if h.stale != "" {
				m.Detail = h.stale
			}
		} else {
			w, ok := containers[k.scope]
			if !ok {
				continue
			}
			m.Container, m.Image = w.Name, w.Image
			m.InUse, m.UseNote = UseUnknown, reasonContainerUsage+" (container "+orUnknown(w.State)+")"
			d, _, why := s.containerRelease(ctx, w.Workload)
			sum := fixes[scopeKey(h.ID, k.scope, match.AdvisorySource(k.source))]
			m.Fix = containerFix(d, why, sum)
			if own, _, _ := notOwn(d, m.Packages); own != "" && sum == nil && why == "" {
				m.Fix = own
			}
		}
		found[h.ID] = true
		s.res.Matches = append(s.res.Matches, m)
	}
	return nil
}

// packageMatcher matches package names: a pattern, or a name exactly or
// followed by a version (php: php8.2; postgresql: postgresql-16), either
// with "t64" appended, the name Debian 13 and Ubuntu 24.04 gave the
// libraries of the 64-bit time_t transition (libssl3: libssl3t64; demo,
// 2026-12-20): without it, a host with libssl3t64 would be "not
// installed".
func packageMatcher(term string, glob bool) func(string) bool {
	if glob {
		return newMatcher(term, true).match
	}
	re := regexp.MustCompile("^" + regexp.QuoteMeta(term) + "(-?[0-9][0-9.]*)?(t64)?$")
	return re.MatchString
}

func orUnknown(s string) string {
	if s == "" {
		return "state unknown"
	}
	return s
}

// hostUse sets whether a host's package is in use.
func (s *search) hostUse(m *Match, h *host, users []store.PackageUser) {
	switch {
	case h.state == nil:
		m.InUse, m.UseNote = UseUnknown, "use not recorded yet"
	case h.state.UsageUnknown != "":
		m.InUse, m.UseNote = UseUnknown, h.state.UsageUnknown
	case len(users) == 0:
		m.InUse, m.UseNote = UseNo, noteNotInUse
	default:
		m.InUse = UseYes
		for _, u := range users {
			m.UsedBy = append(m.UsedBy, u.Name)
		}
	}
}

func (s *search) units(ctx context.Context, byID map[string]*host, found map[string]bool) error {
	// "nginx" finds nginx.service; a pattern also matches without the
	// suffix ("ngin*").
	names := []string{s.q.Term, s.q.Term + ".service"}
	if strings.HasSuffix(s.q.Term, ".service") {
		names = names[:1]
	}
	units, err := s.st.WhereWorkloads(ctx, store.WorkloadUnit, names, s.q.Glob)
	if err != nil {
		return err
	}
	mt := newMatcher(s.q.Term, s.q.Glob)
	for _, u := range units {
		h := byID[u.HostID]
		base := strings.TrimSuffix(u.Name, ".service")
		if h == nil || !mt.match(u.Name) && !mt.match(base) {
			continue
		}
		m := Match{Host: h.Name, What: WhatUnit, Name: u.Name, InUse: UseNo, UseNote: strings.TrimSpace(u.State + " " + u.SubState)}
		if u.State == "active" {
			m.InUse = UseYes
		}
		if u.Package != "" {
			name, _, _ := strings.Cut(u.Package, ":")
			m.Detail = "from package " + name
		}
		found[h.ID] = true
		s.res.Matches = append(s.res.Matches, m)
	}
	return nil
}

func (s *search) processes(ctx context.Context, byID map[string]*host, found map[string]bool) error {
	used, err := s.st.WhereUsedBy(ctx, s.q.Term, s.q.Glob)
	if err != nil {
		return err
	}
	for _, hostID := range slices.Sorted(maps.Keys(used)) {
		h := byID[hostID]
		if h == nil {
			continue
		}
		procs := map[string][]string{} // process -> packages it maps
		for pkg, us := range used[hostID] {
			for _, u := range us {
				if u.Kind == store.UserProcess {
					procs[u.Name] = append(procs[u.Name], pkg)
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(procs)) {
			pkgs := procs[name]
			slices.Sort(pkgs)
			found[h.ID] = true
			s.res.Matches = append(s.res.Matches, Match{Host: h.Name, What: WhatProcess, Name: name, InUse: UseYes,
				UseNote: "running outside a systemd unit", Detail: "maps files of " + listNames(pkgs, 5)})
		}
	}
	return nil
}

// listNames lists up to n names and counts the rest.
func listNames(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:n], ", ") + fmt.Sprintf(" and %d more", len(names)-n)
}

// images matches containers by image; a container whose declared version
// matched (declaredIn) is not named again for its image.
func (s *search) images(byID map[string]*host, containers map[int64]store.HostWorkload, found map[string]bool, declaredIn map[int64]bool) {
	ids := slices.Sorted(maps.Keys(containers))
	for _, id := range ids {
		c := containers[id]
		h := byID[c.HostID]
		if h == nil || declaredIn[id] || !s.imageMatches(c.Workload) {
			continue
		}
		m := Match{Host: h.Name, Container: c.Name, Image: c.Image, What: WhatImage, Name: c.Image}
		containerUse(&m, c)
		m.Detail = imageDetail(c, false)
		found[h.ID] = true
		s.res.Matches = append(s.res.Matches, m)
	}
}

// containerUse: a container's image or declared software is in use when
// the container runs.
func containerUse(m *Match, c store.HostWorkload) {
	m.InUse, m.UseNote = UseNo, "container "+orUnknown(c.State)
	if c.State == "running" {
		m.InUse = UseYes
	}
}

// imageDetail describes a container's image: its compose service, base
// and image ID ("compose shop/web · base debian 12 · image sha256:…"),
// with the reference first when ref is set.
func imageDetail(c store.HostWorkload, ref bool) string {
	var detail []string
	if ref {
		detail = append(detail, "image "+c.Image)
	}
	if c.ComposeProject != "" {
		detail = append(detail, "compose "+c.ComposeProject+"/"+c.ComposeService)
	}
	if c.OSID != "" {
		detail = append(detail, "base "+strings.TrimSpace(c.OSID+" "+c.OSVersionID))
	}
	if c.ImageID != "" {
		detail = append(detail, "image "+imageref.ShortDigest(c.ImageID))
	}
	return strings.Join(detail, " · ")
}

// declared matches the versions containers' images declare (PHP_VERSION,
// the OCI version label) by their software's names ("php", "nodejs"). A
// container whose package list already has the software (the nginx image's
// nginx.org package) is left to the package match: dpkg knows better than
// a declaration. It returns the containers with a match.
func (s *search) declared(ctx context.Context, byID map[string]*host, containers map[int64]store.HostWorkload,
	found map[string]bool) (map[int64]bool, error) {
	pm := packageMatcher(strings.ToLower(s.q.Term), s.q.Glob)
	out := map[int64]bool{}
	for _, id := range slices.Sorted(maps.Keys(containers)) {
		c := containers[id]
		h := byID[c.HostID]
		if h == nil {
			continue
		}
		for _, d := range declared.FromImage(c.ImageMeta, c.Image) {
			names := declared.Names(d.Product)
			if !slices.ContainsFunc(names, pm) {
				continue
			}
			held, err := s.holds(ctx, c.HostID, id, names)
			if err != nil {
				return nil, err
			}
			if held {
				continue
			}
			m := Match{Host: h.Name, Container: c.Name, Image: c.Image, What: WhatDeclared, Name: d.Product, Version: d.Version,
				Source: d.Source, Basis: "declared by the image (" + d.Source + "), not confirmed by the distributor: " +
					"no advisory is matched against it"}
			switch {
			case s.q.Ranged():
				if in, ok := declared.InRange(d.Product, d.Version, s.q.Bounds); ok {
					m.InRange = &in
				} else {
					m.Basis += "; the version cannot be compared"
				}
			case s.q.Version != "":
				m.Compare = declared.CompareTo(d.Product, d.Version, s.q.Version)
			}
			containerUse(&m, c)
			m.Detail = imageDetail(c, true)
			found[h.ID] = true
			out[id] = true
			s.res.Matches = append(s.res.Matches, m)
		}
	}
	return out, nil
}

// holds reports whether a container's installed packages hold software
// by one of its names, as a binary or source package, alone or followed by
// a version (postgresql: postgresql-17). It reads the one container's
// packages: searching the names over all hosts took a third of a search
// at 1,000 hosts (M4 step 2 acceptance).
func (s *search) holds(ctx context.Context, hostID string, scope int64, names []string) (bool, error) {
	comps, err := s.st.ComponentsByHost(ctx, hostID, scope)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		pm := packageMatcher(n, false)
		for _, c := range comps {
			if c.Kind == "deb" && match.InstalledState(c.Status) && (pm(c.Name) || pm(c.SourceName)) {
				return true, nil
			}
		}
	}
	return false, nil
}

// imageMatches reports whether a container's image is the searched one,
// by the rules the watchlist's image entries use (imageref.Pattern).
func (s *search) imageMatches(c store.Workload) bool {
	return imageref.Compile(s.q.Term).Match(c.Image, c.ImageID, c.RepoDigests)
}
