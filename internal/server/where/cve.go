package where

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/declared"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// cve answers a CVE search: per host and container one state, never blank
// (ADR 0015, section 2).
func (s *search) cve(ctx context.Context) error {
	id := s.q.Term
	rows, err := s.st.DebianAdvisoryRows(ctx, id)
	if err != nil {
		return err
	}
	info := &CVEInfo{ID: id, Debian: []DebianRow{}}
	tracker := map[string]store.DebianAdvisory{} // release\x00source
	var sources []string
	kernel := false
	for _, r := range rows {
		info.Debian = append(info.Debian, DebianRow{Release: r.Release, Source: r.Source, Status: r.Status,
			FixedVersion: r.FixedVersion, Urgency: r.Urgency})
		tracker[r.Release+"\x00"+r.Source] = r
		sources = append(sources, r.Source)
		kernel = kernel || match.KernelSource(r.Source)
	}
	slices.Sort(sources)
	sources = slices.Compact(sources)
	kev, err := s.st.KEV(ctx, []string{id})
	if err != nil {
		return err
	}
	if k, ok := kev[id]; ok {
		info.KEV = &KEVInfo{DateAdded: k.DateAdded, Ransomware: k.Ransomware, Name: k.Name}
	}
	epss, err := s.st.EPSS(ctx, []string{id})
	if err != nil {
		return err
	}
	if e, ok := epss[id]; ok {
		info.EPSS = &EPSSInfo{Score: e.EPSS, Percentile: e.Percentile}
	}
	s.res.CVE = info
	entries, err := s.st.Watchlist(ctx)
	if err != nil {
		return err
	}
	s.watch = actions.NewWatchlist(entries)

	if len(sources) == 0 {
		// Debian does not track it: nothing can be said about any host.
		for _, h := range s.hosts {
			s.addUnknown("Debian's tracker does not list "+id, h.Name)
		}
		return nil
	}

	comps, err := s.st.WhereComponents(ctx, store.ComponentQuery{Sources: sources})
	if err != nil {
		return err
	}
	if kernel {
		signed, err := s.st.WhereComponents(ctx, store.ComponentQuery{Name: "linux-signed*", Glob: true})
		if err != nil {
			return err
		}
		comps = append(comps, signed...)
	}
	want := map[string]bool{}
	for _, src := range sources {
		want[src] = true
	}
	byHost := map[string][]store.HostComponent{} // hostID -> host packages of the CVE's sources
	byContainer := map[int64][]store.HostComponent{}
	kernelPkgs := map[string][]store.HostComponent{} // hostID -> host packages of the CVE's kernel sources
	var names []string
	for _, c := range comps {
		src := match.AdvisorySource(c.SourceName)
		if !want[src] || !match.InstalledState(c.Status) {
			continue
		}
		if match.KernelSource(src) {
			// Only the running kernel counts (ADR 0010): an installed
			// package of the kernel's source (linux-libc-dev, an image
			// that does not run) is not the kernel, and a container has
			// none of its own.
			if c.Scope == 0 {
				kernelPkgs[c.HostID] = append(kernelPkgs[c.HostID], c)
				names = append(names, c.Name)
			}
			continue
		}
		names = append(names, c.Name)
		if c.Scope == 0 {
			byHost[c.HostID] = append(byHost[c.HostID], c)
		} else {
			byContainer[c.Scope] = append(byContainer[c.Scope], c)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	users, err := s.st.WherePackageUsers(ctx, names)
	if err != nil {
		return err
	}
	s.orig, err = s.origins(ctx, names)
	if err != nil {
		return err
	}
	open, err := s.st.WhereOpenFindings(ctx, nil, id)
	if err != nil {
		return err
	}
	findings := map[string]store.Finding{} // scopeKey
	for _, f := range open {
		findings[scopeKey(f.HostID, f.Scope, f.Source)] = f
	}
	containers, err := s.containers(ctx)
	if err != nil {
		return err
	}
	byID := s.hostByID()
	inContainers := map[string][]int64{} // hostID -> containers with the packages
	for _, cid := range slices.Sorted(maps.Keys(byContainer)) {
		if w, ok := containers[cid]; ok {
			inContainers[w.HostID] = append(inContainers[w.HostID], cid)
		}
	}

	var kernelSources []string
	for _, src := range sources {
		if match.KernelSource(src) {
			kernelSources = append(kernelSources, src)
		}
	}
	for _, h := range s.hosts {
		inst := installedSources(byHost[h.ID])
		// Every host runs a kernel: a kernel CVE is never "not installed"
		// for lack of a kernel package.
		has := len(inst) > 0 || len(kernelSources) > 0
		found := false
		switch {
		case !h.known:
			s.addUnknown(h.unknown, h.Name)
		case !has && h.stale != "":
			s.addUnknown(h.stale, h.Name)
		case !has && (h.state == nil || h.state.Status != store.MatchMatched):
			// Which packages hold the CVE on this release is Debian's
			// answer for Debian only: "not installed" would be a guess.
			s.addUnknown(notAssessed(h), h.Name)
		default:
			for _, src := range slices.Sorted(maps.Keys(inst)) {
				found = true
				m, err := s.cveOnHost(ctx, h, src, inst[src], tracker, findings, users[h.ID])
				if err != nil {
					return err
				}
				s.res.Matches = append(s.res.Matches, m)
			}
			if len(kernelSources) > 0 {
				said, err := s.kernelOnHost(ctx, h, kernelSources, kernelPkgs[h.ID], tracker, findings)
				if err != nil {
					return err
				}
				found = found || said
			}
		}
		for _, cid := range inContainers[h.ID] {
			w := containers[cid]
			cinst := installedSources(byContainer[cid])
			for _, src := range slices.Sorted(maps.Keys(cinst)) {
				found = true
				s.res.Matches = append(s.res.Matches, s.cveInContainer(ctx, h, w, src, cinst[src], tracker, findings))
			}
		}
		if !found && h.known && h.stale == "" && h.state != nil && h.state.Status == store.MatchMatched {
			s.res.NotInstalled++
		}
	}
	for _, c := range containers {
		if h := byID[c.HostID]; h != nil && c.InventoryStatus != "ok" {
			s.addUnknown(reasonContainerPkgs, h.Name+"/"+c.Name)
		}
	}
	return s.declaredForCVE(ctx, sources, containers, byID)
}

// declaredForCVE lists the versions containers' images declare for the
// CVE's software: a product whose name or alias names one of the CVE's
// Debian sources, by the rules of a name search ("php" names php8.2,
// "openjdk" openjdk-17). A container whose packages hold the software is
// answered by the package match above, as in a name search.
func (s *search) declaredForCVE(ctx context.Context, sources []string, containers map[int64]store.HostWorkload, byID map[string]*host) error {
	groups := map[string]*DeclaredGroup{}
	for _, id := range slices.Sorted(maps.Keys(containers)) {
		c := containers[id]
		h := byID[c.HostID]
		if h == nil {
			continue
		}
		for _, d := range declared.FromImage(c.ImageMeta, c.Image) {
			names := declared.Names(d.Product)
			var srcs []string
			for _, src := range sources {
				if slices.ContainsFunc(names, func(n string) bool { return packageMatcher(n, false)(src) }) {
					srcs = append(srcs, src)
				}
			}
			if len(srcs) == 0 {
				continue
			}
			held, err := s.holds(ctx, c.HostID, id, names)
			if err != nil {
				return err
			}
			if held {
				continue
			}
			g := groups[d.Product]
			if g == nil {
				g = &DeclaredGroup{Product: d.Product, Name: declared.Display(d.Product)}
				groups[d.Product] = g
			}
			for _, src := range srcs {
				if !slices.Contains(g.Sources, src) {
					g.Sources = append(g.Sources, src)
				}
			}
			m := Match{Host: h.Name, Container: c.Name, Image: c.Image, What: WhatDeclared, Name: d.Product, Version: d.Version,
				Source: d.Source, Basis: "declared by the image (" + d.Source + "), not confirmed by the distributor: not assessed for " +
					s.q.Term}
			containerUse(&m, c)
			m.Detail = imageDetail(c, true)
			g.Matches = append(g.Matches, m)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(groups)) {
		g := groups[p]
		slices.Sort(g.Sources)
		s.res.Declared = append(s.res.Declared, *g)
	}
	return nil
}

// cveOnHost is the state of a CVE in one source package on a host.
func (s *search) cveOnHost(ctx context.Context, h *host, src string, cs []store.HostComponent,
	tracker map[string]store.DebianAdvisory, findings map[string]store.Finding, users store.PackageUsers) (Match, error) {
	m := Match{Host: h.Name, What: WhatPackage, Name: src, Source: src, Version: sourceVersions(cs), Packages: s.orig.packages(cs)}
	var us []store.PackageUser
	for _, c := range cs {
		us = append(us, users[c.Name]...)
	}
	s.hostUse(&m, h, dedupUsers(us))
	if f, ok := findings[scopeKey(h.ID, 0, src)]; ok {
		return m, s.hostFinding(ctx, &m, f)
	}
	switch {
	case h.state == nil:
		m.State, m.Detail = StateUnknown, "not matched yet"
		return m, nil
	case h.state.Status != store.MatchMatched:
		m.State, m.Detail = StateUnknown, "not assessed"
		if len(h.state.Gaps) > 0 {
			m.Detail = h.state.Gaps[0].Detail
		}
		return m, nil
	}
	if why, state, from := notOwn(m.Packages); why != "" {
		m.State, m.Detail = state, from+": Debian's data does not apply"
		if state == StateBackports {
			m.Detail = from + ": Debian's security support and the release's data do not cover backports"
		}
		return m, nil
	}
	release := strings.TrimPrefix(h.state.Ecosystem, "Debian:")
	r, ok := tracker[release+"\x00"+src]
	switch {
	case !ok:
		m.State, m.Detail = StateUnknown, "Debian's tracker lists "+src+" for this CVE, but not in "+release
	case r.Status == "resolved" && r.FixedVersion == "0":
		m.State, m.Detail = StateNotAffected, "Debian: "+src+" in "+release+" was never affected"
	case r.Status == "resolved" && allAtLeast(cs, r.FixedVersion):
		m.State, m.Detail = StateFixed, fixedDetail(r.FixedVersion, release)+"; installed "+m.Version
	case r.Status == "resolved":
		m.State, m.Detail = StateUnknown, "not matched yet (fixed in "+r.FixedVersion+", installed "+m.Version+")"
	default:
		m.State, m.Detail = StateUnknown, "not matched yet (Debian: "+r.Status+")"
	}
	return m, nil
}

// hostFinding is the state of a host match from the open finding.
func (s *search) hostFinding(ctx context.Context, m *Match, f store.Finding) error {
	m.State, m.Detail = s.findingState(f)
	if m.State == StateNoFix {
		if why := s.mitigate(f, nil); why != "" {
			m.Mitigate = true
			m.Detail += "; mitigate: " + why
		}
	}
	useOfFinding(m, f.Usage)
	var err error
	m.Actions, err = s.findingLinks(ctx, f, m.State)
	return err
}

// kernelOnHost answers a kernel CVE on a host from its running kernel
// alone (ADR 0010): the open findings of its kernel sources, else the
// running kernel its latest match recorded. said is false only when the
// host's running kernel is of a source the CVE does not name.
func (s *search) kernelOnHost(ctx context.Context, h *host, sources []string, pkgs []store.HostComponent,
	tracker map[string]store.DebianAdvisory, findings map[string]store.Finding) (said bool, err error) {
	bySource := installedSources(pkgs)
	for _, src := range sources {
		f, ok := findings[scopeKey(h.ID, 0, src)]
		if !ok {
			continue
		}
		m := Match{Host: h.Name, What: WhatPackage, Name: src, Source: src, Version: f.Installed,
			Packages: s.orig.packages(findingPackages(bySource[src], f))}
		if err := s.hostFinding(ctx, &m, f); err != nil {
			return false, err
		}
		s.res.Matches = append(s.res.Matches, m)
		said = true
	}
	if said {
		return true, nil
	}
	switch {
	case h.state == nil:
		s.addUnknown("not matched yet", h.Name)
		return true, nil
	case h.state.Status != store.MatchMatched:
		s.addUnknown(notAssessed(h), h.Name)
		return true, nil
	}
	k := h.state.Kernel
	if k.Source == "" {
		why := lowerFirst(k.Unknown)
		if why == "" {
			why = reasonKernelNotRecorded
		}
		s.addUnknown(why, h.Name)
		return true, nil
	}
	if !slices.Contains(sources, k.Source) {
		return false, nil
	}
	var image []store.HostComponent
	for _, c := range bySource[k.Source] {
		if c.Name == k.Image {
			image = append(image, c)
		}
	}
	m := Match{Host: h.Name, What: WhatPackage, Name: k.Source, Source: k.Source, Version: k.Version,
		Packages: s.orig.packages(image), InUse: UseYes, UsedBy: []string{store.UsageRunningKernel}}
	release := strings.TrimPrefix(h.state.Ecosystem, "Debian:")
	r, ok := tracker[release+"\x00"+k.Source]
	switch {
	case !ok:
		m.State, m.Detail = StateUnknown, "Debian's tracker lists "+k.Source+" for this CVE, but not in "+release
	case r.Status == "resolved" && r.FixedVersion == "0":
		m.State, m.Detail = StateNotAffected, "Debian: "+k.Source+" in "+release+" was never affected"
	case r.Status == "resolved" && atLeast(k.Version, r.FixedVersion):
		switch {
		case k.Unconfirmed != "":
			m.State, m.Detail = StateUnknown, k.Unconfirmed+"; its version is at or above the fix ("+r.FixedVersion+")"
		case !k.Exact:
			m.State, m.Detail = StateUnknown, "build of the running kernel unknown: its package "+k.Image+" "+k.Version+
				" is at or above the fix ("+r.FixedVersion+"), the running build may be older"
		default:
			m.State, m.Detail = StateFixed, fixedDetail(r.FixedVersion, release)+"; running kernel "+k.Version
		}
	case r.Status == "resolved":
		m.State, m.Detail = StateUnknown, "not matched yet (fixed in "+r.FixedVersion+", running kernel "+k.Version+")"
	default:
		m.State, m.Detail = StateUnknown, "not matched yet (Debian: "+r.Status+")"
	}
	s.res.Matches = append(s.res.Matches, m)
	return true, nil
}

// findingPackages are the packages a finding names, of those installed.
func findingPackages(cs []store.HostComponent, f store.Finding) []store.HostComponent {
	var out []store.HostComponent
	for _, c := range cs {
		if slices.ContainsFunc(f.Binaries, func(b store.FindingBinary) bool { return b.Name == c.Name }) {
			out = append(out, c)
		}
	}
	return out
}

// cveInContainer is the state of a CVE in one source package in a
// container.
func (s *search) cveInContainer(ctx context.Context, h *host, w store.HostWorkload, src string, cs []store.HostComponent,
	tracker map[string]store.DebianAdvisory, findings map[string]store.Finding) Match {
	m := Match{Host: h.Name, Container: w.Name, Image: w.Image, What: WhatPackage, Name: src, Source: src,
		Version: sourceVersions(cs), Packages: s.orig.packages(cs), InUse: UseUnknown, UseNote: reasonContainerUsage}
	release, why := s.containerRelease(ctx, w.Workload)
	if why != "" {
		m.State, m.Detail = StateUnknown, "not assessed: "+lowerFirst(why)
		return m
	}
	if f, ok := findings[scopeKey(w.HostID, w.ID, src)]; ok {
		m.State, m.Detail = s.findingState(f)
		if m.State == StateNoFix {
			if why := s.mitigate(f, &w); why != "" {
				m.Mitigate = true
				m.Detail += "; mitigate: " + why
			}
		}
		return m
	}
	if own, state, from := notOwn(m.Packages); own != "" {
		m.State, m.Detail = state, from+": Debian's data does not apply"
		return m
	}
	r, ok := tracker[release+"\x00"+src]
	switch {
	case !ok:
		m.State, m.Detail = StateUnknown, "Debian's tracker lists "+src+" for this CVE, but not in "+release
	case r.Status == "resolved" && r.FixedVersion == "0":
		m.State, m.Detail = StateNotAffected, "Debian: "+src+" in "+release+" was never affected"
	case r.Status == "resolved" && allAtLeast(cs, r.FixedVersion):
		m.State, m.Detail = StateFixed, fixedDetail(r.FixedVersion, release)+"; installed "+m.Version
	default:
		m.State, m.Detail = StateUnknown, "not matched yet (Debian: "+r.Status+")"
	}
	return m
}

// findingState is findingState with the summary's rule for a CVE in CISA
// KEV that Debian rates unimportant and has no fix for: unconfirmed, to
// check, never "mitigate" (ADR 0010, decided 2026-12-08; the summary and
// the queue count it so).
func (s *search) findingState(f store.Finding) (state, detail string) {
	inKEV := s.res.CVE != nil && s.res.CVE.KEV != nil
	if r := actions.UnconfirmedReason(f, inKEV); r != "" && f.Unconfirmed == "" {
		return StateUnconfirmed, r
	}
	return findingState(f)
}

// mitigate says why a CVE without a fix needs action anyway: it is in
// CISA KEV, or the finding is on the watchlist (in a container also by
// its image: c). "" when neither: an old, unimportant CVE is not an alarm.
func (s *search) mitigate(f store.Finding, c *store.HostWorkload) string {
	if s.res.CVE != nil && s.res.CVE.KEV != nil {
		return "in CISA KEV"
	}
	es := s.watch.Match(f)
	if c != nil {
		es = s.watch.MatchContainer(f, actions.ContainerInfoOf(*c))
	}
	if len(es) == 0 {
		return ""
	}
	labels := make([]string, 0, len(es))
	for _, e := range es {
		labels = append(labels, actions.WatchLabel(e))
	}
	return "on the watchlist (" + strings.Join(labels, ", ") + ")"
}

// notAssessed says why a host's CVE state cannot be told from Debian's data.
func notAssessed(h *host) string {
	if h.state != nil && len(h.state.Gaps) > 0 {
		return lowerFirst(h.state.Gaps[0].Short)
	}
	return "not matched yet"
}

func dedupUsers(us []store.PackageUser) []store.PackageUser {
	slices.SortFunc(us, func(a, b store.PackageUser) int { return strings.Compare(a.Name, b.Name) })
	return slices.CompactFunc(us, func(a, b store.PackageUser) bool { return a.Name == b.Name })
}

func (o originIndex) packages(cs []store.HostComponent) []Package {
	out := make([]Package, 0, len(cs))
	for _, c := range cs {
		out = append(out, o.pkg(c))
	}
	return out
}

// sourceVersions lists the distinct installed source versions.
func sourceVersions(cs []store.HostComponent) string {
	var vs []string
	for _, c := range cs {
		vs = append(vs, c.SourceVersion)
	}
	slices.Sort(vs)
	return strings.Join(slices.Compact(vs), ", ")
}

// allAtLeast reports whether every installed source version has the fix.
// atLeast reports whether version is at or above fixed; false when either
// does not parse.
func atLeast(version, fixed string) bool {
	v, err := debversion.NewVersion(version)
	if err != nil {
		return false
	}
	fv, err := debversion.NewVersion(fixed)
	return err == nil && !v.LessThan(fv)
}

func allAtLeast(cs []store.HostComponent, fixed string) bool {
	fv, err := debversion.NewVersion(fixed)
	if err != nil {
		return false
	}
	for _, c := range cs {
		v, err := debversion.NewVersion(c.SourceVersion)
		if err != nil || v.LessThan(fv) {
			return false
		}
	}
	return len(cs) > 0
}

// stableUpdate is the version suffix of a Debian update to a released
// distribution (+deb12u5, ~deb12u1): the fix was backported to the
// release's version line.
var stableUpdate = regexp.MustCompile(`[+~]deb[0-9]+u[0-9]+`)

// fixedDetail names the fixed version, and when it is a Debian update of
// the release, that it is a backport: compare with Debian's version, not
// upstream's.
func fixedDetail(fixed, release string) string {
	if stableUpdate.MatchString(fixed) {
		return "fixed in " + fixed + " (Debian backport to " + release + ")"
	}
	return "fixed in " + fixed
}
