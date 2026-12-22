package where

import (
	"cmp"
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
	urows, err := s.st.UbuntuAdvisoryRows(ctx, id)
	if err != nil {
		return err
	}
	ukernel, err := s.st.UbuntuKernelAdvisoryRows(ctx, id)
	if err != nil {
		return err
	}
	info := &CVEInfo{ID: id, Debian: []DebianRow{}, Ubuntu: []UbuntuRow{}, NotListed: []string{}}
	// Rows by ecosystem and source: Debian's, and Canonical's in the
	// tracker's form (match.UbuntuRows).
	tracker := map[string]store.DebianAdvisory{}
	// lists: the sources each distribution's data names for the CVE.
	lists := map[match.Distro]map[string]bool{match.DistroDebian: {}, match.DistroUbuntu: {}}
	var sources []string
	kernel := false
	for _, r := range rows {
		info.Debian = append(info.Debian, DebianRow{Release: r.Release, Source: r.Source, Status: r.Status,
			FixedVersion: r.FixedVersion, Urgency: r.Urgency})
		tracker[match.Ecosystem(r.Release)+"\x00"+r.Source] = r
		lists[match.DistroDebian][r.Source] = true
		sources = append(sources, r.Source)
		kernel = kernel || match.KernelSource(r.Source)
	}
	for _, r := range urows {
		info.Ubuntu = append(info.Ubuntu, UbuntuRow{Release: r.Release, Source: r.Source, Pro: r.Pro, FixedVersion: r.FixedVersion,
			Priority: r.Priority})
		lists[match.DistroUbuntu][r.Source] = true
		sources = append(sources, r.Source)
	}
	for _, r := range match.UbuntuRows(urows) {
		tracker[match.UbuntuEcosystem(r.Release)+"\x00"+r.Source] = r
	}
	// Canonical's kernel rows by variant, in the tracker's form; uvariants:
	// the variants it lists per release. A variant missing is no data.
	var krows []store.UbuntuAdvisory
	uvariants := map[string][]string{}
	for _, k := range ukernel {
		if !slices.Contains(info.UbuntuKernel, k.Release) {
			info.UbuntuKernel = append(info.UbuntuKernel, k.Release)
		}
		for v, fix := range k.Variants {
			krows = append(krows, store.UbuntuAdvisory{Release: k.Release, Source: v, Advisory: k.Advisory, Pro: k.Pro,
				FixedVersion: fix.FixedVersion, Priority: cmp.Or(fix.Priority, k.Priority)})
			if !slices.Contains(uvariants[k.Release], v) {
				uvariants[k.Release] = append(uvariants[k.Release], v)
			}
		}
	}
	for _, r := range match.UbuntuRows(krows) {
		tracker[match.UbuntuEcosystem(r.Release)+"\x00"+r.Source] = r
	}
	ukernelSources := map[string]bool{} // every variant listed, and the sources of its signed images
	for _, vs := range uvariants {
		for _, v := range vs {
			ukernelSources[v] = true
		}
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
	// listed: whether each distribution's data lists the CVE at all. Where
	// it does not, a matched host and an assessed container of the
	// distribution are unknown, never "not installed" (notListed).
	listed := map[match.Distro]bool{match.DistroDebian: len(rows) > 0, match.DistroUbuntu: len(urows) > 0 || len(ukernel) > 0}
	// Which distributions of the fleet do not list it (both without hosts).
	fleet := map[match.Distro]bool{}
	for _, h := range s.hosts {
		fleet[hostDistro(h)] = true
	}
	for _, d := range []match.Distro{match.DistroDebian, match.DistroUbuntu} {
		if !listed[d] && (len(s.hosts) == 0 || fleet[d]) {
			info.NotListed = append(info.NotListed, notListed(d, "it"))
		}
	}
	s.res.CVE = info
	entries, err := s.st.Watchlist(ctx)
	if err != nil {
		return err
	}
	s.watch = actions.NewWatchlist(entries)
	containers, err := s.containers(ctx)
	if err != nil {
		return err
	}
	byID := s.hostByID()
	ofHost := map[string][]int64{} // hostID -> its containers
	for _, cid := range slices.Sorted(maps.Keys(containers)) {
		ofHost[containers[cid].HostID] = append(ofHost[containers[cid].HostID], cid)
	}

	if len(sources) == 0 && len(ukernel) == 0 {
		// Neither distribution tracks it: nothing can be said about any
		// host or container.
		for _, h := range s.hosts {
			s.addUnknown(untracked(h, id), h.Name)
			for _, cid := range ofHost[h.ID] {
				s.unlistedInContainer(ctx, h, containers[cid], listed)
			}
		}
		s.containersNotCollected(containers, byID)
		return nil
	}

	query := slices.Clone(sources)
	for v := range ukernelSources {
		// The running image's package is of linux-signed[-<variant>].
		query = append(query, v, "linux-signed"+strings.TrimPrefix(v, "linux"))
	}
	slices.Sort(query)
	comps, err := s.st.WhereComponents(ctx, store.ComponentQuery{Sources: slices.Compact(query)})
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
	want := maps.Clone(ukernelSources)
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
		if match.KernelSource(src) || ukernelSources[src] {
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

	var kernelSources []string
	for _, src := range sources {
		if match.KernelSource(src) {
			kernelSources = append(kernelSources, src)
		}
	}
	for _, h := range s.hosts {
		d := hostDistro(h)
		matched := h.state != nil && h.state.Status == store.MatchMatched
		// Only the sources the host's distribution names for the CVE: a
		// package Debian lists is not Ubuntu's answer. A host not matched
		// keeps them all, each unknown with the reason.
		inst := installedSources(byHost[h.ID])
		if matched {
			maps.DeleteFunc(inst, func(src string, _ []store.HostComponent) bool { return !lists[d][src] })
		}
		// Every host runs a kernel: a kernel CVE is never "not installed"
		// for lack of a kernel package.
		hostKernel := len(kernelSources) > 0
		if d.Ubuntu() {
			hostKernel = len(ukernel) > 0
		}
		has := len(inst) > 0 || hostKernel
		found := false
		switch {
		case !h.known:
			s.addUnknown(h.unknown, h.Name)
		case matched && !listed[d]:
			// The host's distribution does not track it: never "not
			// installed".
			s.addUnknown(notListed(d, id), h.Name)
			found = true
		case !has && h.stale != "":
			s.addUnknown(h.stale, h.Name)
		case !has && (h.state == nil || h.state.Status != store.MatchMatched):
			// Which packages hold the CVE on this release is the
			// distribution's answer for its hosts only: "not installed"
			// would be a guess.
			s.addUnknown(notAssessed(h), h.Name)
		default:
			for _, src := range slices.Sorted(maps.Keys(inst)) {
				found = true
				m, err := s.cveOnHost(ctx, h, d, src, inst[src], tracker, findings, users[h.ID])
				if err != nil {
					return err
				}
				s.res.Matches = append(s.res.Matches, m)
			}
			switch {
			case d.Ubuntu() && hostKernel && !matched:
				s.addUnknown(notAssessed(h), h.Name)
				found = true
			case d.Ubuntu() && hostKernel:
				// Never "not installed": a variant the CVE does not list
				// has no data (decided 2026-12-19).
				release := strings.TrimPrefix(h.state.Ecosystem, "Ubuntu:")
				if _, err := s.kernelOnHost(ctx, h, d, uvariants[release], kernelPkgs[h.ID], tracker, findings); err != nil {
					return err
				}
				found = true
			case hostKernel:
				said, err := s.kernelOnHost(ctx, h, d, kernelSources, kernelPkgs[h.ID], tracker, findings)
				if err != nil {
					return err
				}
				found = found || said
			}
		}
		for _, cid := range ofHost[h.ID] {
			w := containers[cid]
			if s.unlistedInContainer(ctx, h, w, listed) || len(byContainer[cid]) == 0 {
				continue
			}
			cinst := installedSources(byContainer[cid])
			// The sources the container's distribution names for the CVE,
			// as on hosts; Debian's for a container not matched.
			cd, _ := match.DistroOf(w.OSID)
			if cd.ID == "" {
				cd = match.DistroDebian
			}
			maps.DeleteFunc(cinst, func(src string, _ []store.HostComponent) bool { return !lists[cd][src] })
			for _, src := range slices.Sorted(maps.Keys(cinst)) {
				found = true
				s.res.Matches = append(s.res.Matches, s.cveInContainer(ctx, h, w, src, cinst[src], tracker, findings))
			}
		}
		if !found && h.known && h.stale == "" && h.state != nil && h.state.Status == store.MatchMatched {
			s.res.NotInstalled++
		}
	}
	s.containersNotCollected(containers, byID)
	return s.declaredForCVE(ctx, sources, lists, containers, byID)
}

// unlistedInContainer answers an assessed container of a distribution
// whose data does not list the CVE as a matched host of it is answered:
// unknown, with the distribution's wording (notListed), whatever it holds.
// It reports whether it did; a container not assessed is answered by its
// packages as before.
func (s *search) unlistedInContainer(ctx context.Context, h *host, w store.HostWorkload, listed map[match.Distro]bool) bool {
	d, _, why := s.containerRelease(ctx, w.Workload)
	if why != "" || listed[d] {
		return false
	}
	s.addUnknown(notListed(d, s.q.Term), h.Name+"/"+w.Name)
	return true
}

// containersNotCollected lists the containers whose packages were not
// collected as unknown.
func (s *search) containersNotCollected(containers map[int64]store.HostWorkload, byID map[string]*host) {
	for _, c := range containers {
		if h := byID[c.HostID]; h != nil && c.InventoryStatus != "ok" {
			s.addUnknown(reasonContainerPkgs, h.Name+"/"+c.Name)
		}
	}
}

// declaredForCVE lists the versions containers' images declare for the
// CVE's software: a product whose name or alias names one of the CVE's
// sources (Debian's or Canonical's), by the rules of a name search ("php" names php8.2,
// "openjdk" openjdk-17). A container whose packages hold the software is
// answered by the package match above, as in a name search.
func (s *search) declaredForCVE(ctx context.Context, sources []string, lists map[match.Distro]map[string]bool,
	containers map[int64]store.HostWorkload, byID map[string]*host) error {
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
				g = &DeclaredGroup{Product: d.Product, Name: declared.Display(d.Product), From: []string{}}
				groups[d.Product] = g
			}
			for _, src := range srcs {
				if !slices.Contains(g.Sources, src) {
					g.Sources = append(g.Sources, src)
				}
				for _, d := range []match.Distro{match.DistroDebian, match.DistroUbuntu} {
					if lists[d][src] && !slices.Contains(g.From, d.Name()) {
						g.From = append(g.From, d.Name())
					}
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

// cveOnHost is the state of a CVE in one source package on a host of
// distribution d.
func (s *search) cveOnHost(ctx context.Context, h *host, d match.Distro, src string, cs []store.HostComponent,
	tracker map[string]store.DebianAdvisory, findings map[string]store.Finding, users store.PackageUsers) (Match, error) {
	m := Match{Host: h.Name, What: WhatPackage, Name: src, Source: src, Version: sourceVersions(cs), Packages: s.orig.packages(cs),
		Distribution: distroName(h)}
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
	if why, state, from := notOwn(d, m.Packages); why != "" {
		m.State, m.Detail = state, from+": "+d.Name()+"'s data does not apply"
		if state == StateBackports || state == StateUbuntuBackports {
			m.Detail = from + ": " + d.Name() + "'s security support and the release's data do not cover backports"
		}
		return m, nil
	}
	m.State, m.Detail = rowState(d, h.state.Ecosystem, src, m.Version, cs, tracker)
	return m, nil
}

// rowState is the state of a CVE in a source package without an open
// finding, from the row of the distribution's data for the scope's
// ecosystem ("Debian:bookworm", "Ubuntu:24.04").
func rowState(d match.Distro, ecosystem, src, version string, cs []store.HostComponent,
	tracker map[string]store.DebianAdvisory) (state, detail string) {
	_, release, _ := strings.Cut(ecosystem, ":")
	r, ok := tracker[ecosystem+"\x00"+src]
	switch {
	case !ok && d.Ubuntu():
		// Canonical's data leaves out what is not affected, and what it
		// has not checked: the two cannot be told apart.
		return StateUnknown, "Canonical's data lists " + src + " for this CVE, but not in " + release +
			" (not affected, or not checked: the data does not tell)"
	case !ok:
		return StateUnknown, "Debian's tracker lists " + src + " for this CVE, but not in " + release
	case r.Status == "resolved" && r.FixedVersion == "0":
		return StateNotAffected, "Debian: " + src + " in " + release + " was never affected"
	case r.Status == "resolved" && allAtLeast(cs, r.FixedVersion):
		return StateFixed, fixedDetail(d, r, release) + "; installed " + version
	case r.Status == "resolved":
		return StateUnknown, "not matched yet (fixed in " + r.FixedVersion + ", installed " + version + ")"
	case d.Ubuntu():
		return StateUnknown, "not matched yet (Ubuntu: no fix yet)"
	}
	return StateUnknown, "not matched yet (Debian: " + r.Status + ")"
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
func (s *search) kernelOnHost(ctx context.Context, h *host, d match.Distro, sources []string, pkgs []store.HostComponent,
	tracker map[string]store.DebianAdvisory, findings map[string]store.Finding) (said bool, err error) {
	bySource := installedSources(pkgs)
	lookup := sources
	if d.Ubuntu() && h.state != nil && h.state.Kernel.Source != "" && !slices.Contains(sources, h.state.Kernel.Source) {
		// An open finding of a variant the CVE no longer lists stays.
		lookup = append(slices.Clone(sources), h.state.Kernel.Source)
	}
	for _, src := range lookup {
		f, ok := findings[scopeKey(h.ID, 0, src)]
		if !ok {
			continue
		}
		m := Match{Host: h.Name, What: WhatPackage, Name: src, Source: src, Version: f.Installed, Distribution: distroName(h),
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
	release := strings.TrimPrefix(h.state.Ecosystem, d.Ecosystem(""))
	if !slices.Contains(sources, k.Source) {
		if !d.Ubuntu() {
			return false, nil
		}
		why := "Canonical's data lists the kernel for this CVE, but not in " + release + " (not affected, or not checked: the data does not tell)"
		if len(sources) > 0 {
			why = "Canonical's data lists other kernel variants for this CVE, but not " + k.Source + " in " + release +
				" (not affected, or not checked: the data does not tell)"
		}
		s.addUnknown(why, h.Name)
		return true, nil
	}
	var image []store.HostComponent
	for _, c := range bySource[k.Source] {
		if c.Name == k.Image {
			image = append(image, c)
		}
	}
	m := Match{Host: h.Name, What: WhatPackage, Name: k.Source, Source: k.Source, Version: k.Version, Distribution: distroName(h),
		Packages: s.orig.packages(image), InUse: UseYes, UsedBy: []string{store.UsageRunningKernel}}
	r, ok := tracker[h.state.Ecosystem+"\x00"+k.Source]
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
			m.State, m.Detail = StateFixed, fixedDetail(d, r, release)+"; running kernel "+k.Version
		}
	case r.Status == "resolved":
		m.State, m.Detail = StateUnknown, "not matched yet (fixed in "+r.FixedVersion+", running kernel "+k.Version+")"
	case d.Ubuntu():
		m.State, m.Detail = StateUnknown, "not matched yet (Ubuntu: no fix yet)"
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
	if d, ok := match.DistroOf(w.OSID); ok {
		m.Distribution = d.Name()
	}
	d, release, why := s.containerRelease(ctx, w.Workload)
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
	if own, state, from := notOwn(d, m.Packages); own != "" {
		m.State, m.Detail = state, from+": "+d.Name()+"'s data does not apply"
		return m
	}
	m.State, m.Detail = rowState(d, d.Ecosystem(release), src, m.Version, cs, tracker)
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

// hostDistro is the distribution whose data answers for a host: Debian for
// a host of another distribution, which is not matched (notAssessed).
// distroName is the name of a host's distribution, "" when Provenum does
// not match it.
func distroName(h *host) string {
	if h.asset != nil {
		if d, ok := match.DistroOf(h.asset.OSID); ok {
			return d.Name()
		}
	}
	return ""
}

func hostDistro(h *host) match.Distro {
	if h.asset != nil {
		if d, ok := match.DistroOf(h.asset.OSID); ok {
			return d
		}
	}
	return match.DistroDebian
}

// untracked says why a CVE no distribution lists is unknown on a host:
// its distribution's data does not list it, or an Ubuntu host is not
// matched yet (Canonical's data not loaded).
func untracked(h *host, id string) string {
	d := hostDistro(h)
	if d.Ubuntu() && (h.state == nil || h.state.Status != store.MatchMatched) {
		return notAssessed(h)
	}
	return notListed(d, id)
}

// notListed says that a distribution's data does not list a CVE.
func notListed(d match.Distro, id string) string {
	if d.Ubuntu() {
		return "Canonical's data does not list " + id
	}
	return "Debian's tracker does not list " + id
}

// notAssessed says why a host's CVE state cannot be told from its
// distribution's data.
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

// ubuntuUpdate is an Ubuntu revision of an update to a release
// (0ubuntu3.6, 2ubuntu10.6+esm1, 1ubuntu0.1~esm1): Ubuntu's fix in the
// release's version line.
var ubuntuUpdate = regexp.MustCompile(`ubuntu[0-9]+\.[0-9]`)

// fixedDetail names the fixed version, and when it is an update of the
// release, that it is a backport: compare with the distribution's version,
// not upstream's. A fix only Ubuntu Pro has says so.
func fixedDetail(d match.Distro, r store.DebianAdvisory, release string) string {
	out := "fixed in " + r.FixedVersion
	switch {
	case d.Ubuntu() && r.ProOnly:
		out += " (Ubuntu Pro, ESM)"
	case d.Ubuntu() && ubuntuUpdate.MatchString(r.FixedVersion):
		out += " (Ubuntu backport to " + release + ")"
	case !d.Ubuntu() && stableUpdate.MatchString(r.FixedVersion):
		out += " (Debian backport to " + release + ")"
	}
	return out
}
