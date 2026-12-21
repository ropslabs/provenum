package actions

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// part is what the overview counts of one group's findings (one ecosystem
// and source package), with host IDs instead of names. The service keeps
// one per group and recomputes only the groups whose findings changed;
// merge turns all parts into the Overview (ADR 0013, amendment of
// 2026-12-10). Everything in a part is per group, except what merge sums
// up across groups: the KEV entries, the not-installable and unconfirmed
// counts and their hosts.
type part struct {
	kev map[string]*kevPart // advisory

	niFindings int
	niHosts    map[string]bool
	niCauses   map[string]*causePart

	watch map[string]*watchPart // watch line key

	uncFindings int
	uncHosts    map[string]bool
	uncKEV      map[string]bool // advisories in CISA KEV
	uncCauses   map[string]*causePart
	uncItems    map[string]*uncPart

	// support: support limit key -> advisory -> in CISA KEV.
	support map[string]map[string]bool

	watched map[int64]*watchedPart // watchlist entry ID

	containers map[int64]*containerPart // scope: the container's workload ID
	// containerOpen counts per container what has no fix in a public image;
	// urgency: the distribution's severity of the fixed container
	// advisories (the same in every container of the group's release).
	containerOpen map[int64]openCount
	// containerPro: per container, the advisories only Ubuntu Pro fixes
	// (in containerPart.fixed) and their findings; nil when none.
	containerPro map[int64]*containerPart
	urgency      map[string]string
}

// Where a watched finding stands (WatchedItem).
const (
	watchAction = iota
	watchNoFix
	watchNotInstallable
	watchUnconfirmed
	watchStates
)

type watchedPart struct {
	hosts   [watchStates]map[string]bool
	advs    map[string]bool
	kev     map[string]bool
	sources []string
	// containers: the containers' own, as merge counts only the running
	// ones (watchedItems).
	containers map[int64]*watchedContainer
}

type watchedContainer struct {
	states  [watchStates]bool
	advs    map[string]bool
	kev     map[string]bool
	sources []string
}

func newWatchedPart() *watchedPart {
	w := &watchedPart{advs: map[string]bool{}, kev: map[string]bool{}, containers: map[int64]*watchedContainer{}}
	for i := range w.hosts {
		w.hosts[i] = map[string]bool{}
	}
	return w
}

// container returns the part of a container, added if new.
func (w *watchedPart) container(scope int64) *watchedContainer {
	c := w.containers[scope]
	if c == nil {
		c = &watchedContainer{advs: map[string]bool{}, kev: map[string]bool{}}
		w.containers[scope] = c
	}
	return c
}

type kevPart struct {
	entry   store.KEVEntry
	hosts   map[string]bool
	sources []string
	why     []string
}

type causePart struct {
	findings int
	hosts    map[string]bool
}

type watchPart struct {
	item  NoFixItem // Host is the host ID, Hosts unused
	hosts []string  // IDs, in order of first finding
	seen  map[string]bool
	advs  map[string]bool
	kev   map[string]bool // advisories in CISA KEV
}

type uncPart struct {
	item    UnconfirmedItem // Host is the host ID, Hosts unused
	hosts   []string
	seen    map[string]bool
	advs    map[string]bool
	reasons map[string]bool
	links   map[string]bool
}

func newPart() *part {
	return &part{kev: map[string]*kevPart{}, niHosts: map[string]bool{}, niCauses: map[string]*causePart{},
		watch: map[string]*watchPart{}, uncHosts: map[string]bool{}, uncKEV: map[string]bool{},
		uncCauses: map[string]*causePart{}, uncItems: map[string]*uncPart{}, support: map[string]map[string]bool{},
		watched: map[int64]*watchedPart{}, containers: map[int64]*containerPart{}, containerOpen: map[int64]openCount{},
		urgency: map[string]string{}}
}

func (c *causePart) add(hostID string) {
	c.findings++
	c.hosts[hostID] = true
}

func causeOf(m map[string]*causePart, cause string) *causePart {
	c := m[cause]
	if c == nil {
		c = &causePart{hosts: map[string]bool{}}
		m[cause] = c
	}
	return c
}

// add counts one open finding of an active host (ADR 0010):
//   - unconfirmed ones only as unconfirmed;
//   - a published fix that no apt-sources action covers as not
//     installable;
//   - KEV advisories that no action fixes on the summary;
//   - advisories without a fix on "No fix yet", except those of packages
//     whose security support ended;
//   - the advisories of packages with limited support for SupportItem.
//
// A container's finding counts only for the image actions and the
// container alerts (and the watchlist).
func (p *part) add(in Input, f store.Finding, causes Causes) {
	if !store.FindingOpen(f.State) {
		return
	}
	if _, ok := in.Hosts[f.HostID]; !ok {
		return
	}
	if f.Scope != 0 {
		p.addContainer(in, f)
		return
	}
	reason := unconfirmedReason(f, in.Data)
	st := in.States[f.HostID]
	if watched := in.Data.Watch.Match(f); len(watched) > 0 {
		state := watchAction
		switch {
		case reason != "":
			state = watchUnconfirmed
		case f.State == store.FindingAffected:
			state = watchNoFix
		case f.State == store.FindingFixPublished && len(st.Pending.AptSources) == 0:
			state = watchNotInstallable
		}
		p.addWatched(in, f, watched, state)
	}
	if reason != "" {
		p.addUnconfirmed(in, f, reason, causes.Unconfirmed)
		if k, inKEV := in.Data.KEV[f.Advisory]; inKEV && match.NoVariantData(reason) {
			// Known exploited and no data for the running kernel's variant:
			// to check, and never out of sight (maintainer, 2026-12-20).
			p.addKEV(k, f, "to check: "+reason)
		}
		return
	}
	if l, ok := SupportOf(st, f.Source); ok && shownLimit(l, in.Now) {
		key := supportLimitKey(st.Ecosystem, l)
		if p.support[key] == nil {
			p.support[key] = map[string]bool{}
		}
		_, inKEV := in.Data.KEV[f.Advisory]
		p.support[key][f.Advisory] = inKEV
	}
	covered := slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool { return waitsFor(f, is) }) // an apt-sources action
	ended := supportEnded(in, f)
	var why string
	switch {
	case f.State == store.FindingAffected && ended:
		why = "no fix in " + distribution(f.Ecosystem) + ": its security support for " + f.Source + " ended"
	case f.State == store.FindingAffected:
		why = "no fix in " + distribution(f.Ecosystem) + " yet" + urgencyNote(f.Ecosystem, f.Urgency)
	case f.State == store.FindingFixPublished && !covered:
		why = "fix not installable"
		c := causes.Fix("")
		if len(f.Reasons) > 0 {
			why += ": " + f.Reasons[0]
			c = causes.Fix(f.Reasons[0])
		}
		causeOf(p.niCauses, c).add(f.HostID)
		p.niHosts[f.HostID] = true
		p.niFindings++
	}
	k, inKEV := in.Data.KEV[f.Advisory]
	// Debian rates it unimportant: not an alarm, with a fix or without one
	// (ADR 0010, decided 2026-12-08); a published fix is a P1 apt-sources
	// action or counted as not installable.
	if inKEV && why != "" && !unimportant(f.Urgency) {
		p.addKEV(k, f, why)
	}
	if f.State != store.FindingAffected || ended {
		return
	}
	key := f.Ecosystem + "\x00" + f.Source
	kernel := slices.Contains(f.Usage.By, store.UsageRunningKernel)
	if kernel {
		key += "\x00" + f.HostID
	}
	w := p.watch[key]
	if w == nil {
		w = &watchPart{item: NoFixItem{Ecosystem: f.Ecosystem, Source: f.Source, Kernel: kernel},
			seen: map[string]bool{}, advs: map[string]bool{}, kev: map[string]bool{}}
		if kernel {
			w.item.Host, w.item.Installed = f.HostID, f.Installed
		}
		p.watch[key] = w
	}
	if !w.seen[f.HostID] {
		w.seen[f.HostID] = true
		w.hosts = append(w.hosts, f.HostID)
	}
	if !w.advs[f.Advisory] {
		w.advs[f.Advisory] = true
		w.item.Advisories = append(w.item.Advisories, f.Advisory)
		if inKEV {
			w.item.KEV++
			w.kev[f.Advisory] = true
		}
		if unimportant(f.Urgency) {
			w.item.Unimportant++
		}
	}
}

// addKEV counts a known exploited vulnerability no action fixes.
func (p *part) addKEV(k store.KEVEntry, f store.Finding, why string) {
	e := p.kev[f.Advisory]
	if e == nil {
		e = &kevPart{entry: k, hosts: map[string]bool{}}
		p.kev[f.Advisory] = e
	}
	e.hosts[f.HostID] = true
	e.sources = appendUnique(e.sources, f.Source+" ("+ecosystemLabel(f.Ecosystem)+")")
	e.why = appendUnique(e.why, why)
}

func (p *part) addWatched(in Input, f store.Finding, watched []store.WatchEntry, state int) {
	_, inKEV := in.Data.KEV[f.Advisory]
	src := f.Source + " (" + ecosystemLabel(f.Ecosystem) + ")"
	for _, e := range watched {
		w := p.watched[e.ID]
		if w == nil {
			w = newWatchedPart()
			p.watched[e.ID] = w
		}
		if f.Scope != 0 {
			c := w.container(f.Scope)
			c.states[state] = true
			c.advs[f.Advisory] = true
			if inKEV {
				c.kev[f.Advisory] = true
			}
			c.sources = appendUnique(c.sources, src)
			continue
		}
		w.hosts[state][f.HostID] = true
		w.advs[f.Advisory] = true
		if inKEV {
			w.kev[f.Advisory] = true
		}
		w.sources = appendUnique(w.sources, src)
	}
}

func (p *part) addUnconfirmed(in Input, f store.Finding, reason string, cause func(string) string) {
	p.uncFindings++
	p.uncHosts[f.HostID] = true
	_, inKEV := in.Data.KEV[f.Advisory]
	if inKEV {
		p.uncKEV[f.Advisory] = true
	}
	c := reason
	if !IsKEVMinor(reason) {
		c = cause(reason)
	}
	causeOf(p.uncCauses, c).add(f.HostID)

	key := f.Ecosystem + "\x00" + f.Source + "\x00" + c
	kernel := slices.Contains(f.Usage.By, store.UsageRunningKernel)
	if kernel {
		key += "\x00" + f.HostID
	}
	g := p.uncItems[key]
	if g == nil {
		g = &uncPart{item: UnconfirmedItem{Ecosystem: f.Ecosystem, Source: f.Source, Cause: c, Kernel: kernel},
			seen: map[string]bool{}, advs: map[string]bool{}, reasons: map[string]bool{}, links: map[string]bool{}}
		if kernel {
			g.item.Host = f.HostID
		}
		p.uncItems[key] = g
	}
	if !g.seen[f.HostID] {
		g.seen[f.HostID] = true
		g.hosts = append(g.hosts, f.HostID)
	}
	if !g.advs[f.Advisory] {
		g.advs[f.Advisory] = true
		g.item.Advisories = append(g.item.Advisories, f.Advisory)
		if inKEV {
			g.item.KEV++
		}
	}
	if !g.reasons[reason] {
		g.reasons[reason] = true
		g.item.Reasons = append(g.item.Reasons, reason)
	}
	if l := TrackerLink(f.Ecosystem, f.Advisory); IsKEVMinor(reason) && l != "" && !g.links[l] {
		g.links[l] = true
		g.item.Links = append(g.item.Links, l)
	}
}

// merge computes the overview from the parts of every group, with the
// current host names.
func merge(in Input, parts map[store.Group]*part) Overview {
	var o Overview
	o.SupportEnded, o.SupportEnding = supportItems(in, parts)
	names := func(ids []string) []string {
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			out = append(out, hostLabel(in, id))
		}
		slices.Sort(out)
		return out
	}

	watched := map[int64]*watchedPart{}
	kev := map[string]*kevPart{}
	niHosts := map[string]bool{}
	niCauses := map[string]*causePart{}
	uncHosts, uncKEV, watchKEV := map[string]bool{}, map[string]bool{}, map[string]bool{}
	uncCauses := map[string]*causePart{}
	for _, g := range slices.SortedFunc(maps.Keys(parts), func(a, b store.Group) int {
		return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Source, b.Source))
	}) {
		p := parts[g]
		for adv, e := range p.kev {
			m := kev[adv]
			if m == nil {
				m = &kevPart{entry: e.entry, hosts: map[string]bool{}}
				kev[adv] = m
			}
			maps.Copy(m.hosts, e.hosts)
			for _, s := range e.sources {
				m.sources = appendUnique(m.sources, s)
			}
			for _, w := range e.why {
				m.why = appendUnique(m.why, w)
			}
		}
		for id, w := range p.watched {
			m := watched[id]
			if m == nil {
				m = newWatchedPart()
				watched[id] = m
			}
			for i := range w.hosts {
				maps.Copy(m.hosts[i], w.hosts[i])
			}
			maps.Copy(m.advs, w.advs)
			maps.Copy(m.kev, w.kev)
			for _, s := range w.sources {
				m.sources = appendUnique(m.sources, s)
			}
			for scope, c := range w.containers {
				mc := m.container(scope)
				for i, ok := range c.states {
					mc.states[i] = mc.states[i] || ok
				}
				maps.Copy(mc.advs, c.advs)
				maps.Copy(mc.kev, c.kev)
				for _, s := range c.sources {
					mc.sources = appendUnique(mc.sources, s)
				}
			}
		}
		o.NotInstallable.Findings += p.niFindings
		maps.Copy(niHosts, p.niHosts)
		mergeCauses(niCauses, p.niCauses)
		for _, w := range p.watch {
			item := w.item
			if item.Kernel {
				item.Host = hostLabel(in, item.Host)
			}
			item.Hosts = names(w.hosts)
			item.Advisories = slices.Sorted(slices.Values(item.Advisories))
			o.NoFix = append(o.NoFix, item)
			maps.Copy(watchKEV, w.kev)
		}
		o.Unconfirmed.Findings += p.uncFindings
		maps.Copy(uncHosts, p.uncHosts)
		maps.Copy(uncKEV, p.uncKEV)
		mergeCauses(uncCauses, p.uncCauses)
		for _, u := range p.uncItems {
			item := u.item
			if item.Kernel {
				item.Host = hostLabel(in, item.Host)
			}
			item.Hosts = names(u.hosts)
			item.Advisories = slices.Sorted(slices.Values(item.Advisories))
			item.Reasons = slices.Sorted(slices.Values(item.Reasons))
			item.Links = slices.Sorted(slices.Values(item.Links))
			o.Unconfirmed.Items = append(o.Unconfirmed.Items, item)
		}
	}

	for _, e := range kev {
		ko := KEVOpen{Entry: e.entry, Hosts: names(slices.Collect(maps.Keys(e.hosts))),
			Sources: slices.Sorted(slices.Values(e.sources)), Why: slices.Sorted(slices.Values(e.why))}
		o.KEV = append(o.KEV, ko)
	}
	// Most hosts first; known ransomware use first among equals.
	slices.SortFunc(o.KEV, func(a, b KEVOpen) int {
		return cmp.Or(cmp.Compare(len(b.Hosts), len(a.Hosts)), boolFirst(a.Entry.Ransomware, b.Entry.Ransomware),
			strings.Compare(a.Entry.CVE, b.Entry.CVE))
	})

	o.Containers = containerAlerts(in, parts)
	o.Watched = watchedItems(in, watched)
	if o.Watched != nil {
		o.WatchUnmatched = unmatchedHosts(in)
		o.WatchUnmatchedContainers = unmatchedContainers(in)
	}
	o.NoFixKEV = len(watchKEV)
	o.NotInstallable.Hosts = len(niHosts)
	o.NotInstallable.Causes = causeCounts(niCauses)

	// KEV first, then the most advisories that matter (not unimportant).
	slices.SortFunc(o.NoFix, func(a, b NoFixItem) int {
		return cmp.Or(cmp.Compare(b.KEV, a.KEV),
			cmp.Compare(len(b.Advisories)-b.Unimportant, len(a.Advisories)-a.Unimportant),
			cmp.Compare(len(b.Hosts), len(a.Hosts)),
			strings.Compare(a.Source, b.Source), strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Host, b.Host))
	})

	o.Unconfirmed.Hosts, o.Unconfirmed.KEV = len(uncHosts), len(uncKEV)
	o.Unconfirmed.Causes = causeCounts(uncCauses)
	slices.SortFunc(o.Unconfirmed.Items, func(a, b UnconfirmedItem) int {
		return cmp.Or(cmp.Compare(b.KEV, a.KEV), cmp.Compare(len(b.Advisories), len(a.Advisories)),
			strings.Compare(a.Source, b.Source), strings.Compare(a.Ecosystem, b.Ecosystem),
			strings.Compare(a.Cause, b.Cause), strings.Compare(a.Host, b.Host))
	})
	return o
}

func mergeCauses(into, from map[string]*causePart) {
	for c, cp := range from {
		m := causeOf(into, c)
		m.findings += cp.findings
		maps.Copy(m.hosts, cp.hosts)
	}
}

// causeCounts: most findings first.
func causeCounts(m map[string]*causePart) []CauseCount {
	var out []CauseCount
	for c, cp := range m {
		out = append(out, CauseCount{Cause: c, Findings: cp.findings, Hosts: len(cp.hosts)})
	}
	slices.SortFunc(out, func(a, b CauseCount) int {
		return cmp.Or(cmp.Compare(b.Findings, a.Findings), strings.Compare(a.Cause, b.Cause))
	})
	return out
}

// watchedItems says for every watchlist entry where its open findings
// stand, in list order; an entry without any is listed as well.
func watchedItems(in Input, watched map[int64]*watchedPart) []WatchedItem {
	entries := in.Data.Watch.Entries()
	if len(entries) == 0 {
		return nil
	}
	out := make([]WatchedItem, 0, len(entries))
	for _, e := range entries {
		it := WatchedItem{Entry: e}
		if w := watched[e.ID]; w != nil {
			all := map[string]bool{}
			for i := range w.hosts {
				maps.Copy(all, w.hosts[i])
			}
			it.Hosts = len(all)
			it.Action = len(w.hosts[watchAction])
			it.NoFix = len(w.hosts[watchNoFix])
			it.NotInstallable = len(w.hosts[watchNotInstallable])
			it.Unconfirmed = len(w.hosts[watchUnconfirmed])
			advs, kev := maps.Clone(w.advs), maps.Clone(w.kev)
			sources := slices.Clone(w.sources)
			for scope, c := range w.containers {
				info, ok := in.Containers[scope]
				if _, active := in.Hosts[info.HostID]; !ok || !active {
					continue
				}
				if !info.Running {
					it.ContainersStopped++
					continue
				}
				it.Containers++
				if c.states[watchAction] {
					it.ContainerFixed++
				}
				if c.states[watchNoFix] {
					it.ContainerNoFix++
				}
				if c.states[watchUnconfirmed] {
					it.ContainerUnconfirmed++
				}
				maps.Copy(advs, c.advs)
				maps.Copy(kev, c.kev)
				for _, s := range c.sources {
					sources = appendUnique(sources, s)
				}
			}
			it.Advisories, it.KEV = len(advs), len(kev)
			it.Sources = slices.Sorted(slices.Values(sources))
		}
		if e.Kind == store.WatchImage {
			imageContainers(in, &it)
		}
		out = append(out, it)
	}
	return out
}

// imageContainers counts the running containers of an image entry's image
// on the active hosts, and those not assessed with why.
func imageContainers(in Input, it *WatchedItem) {
	e := []store.WatchEntry{it.Entry}
	w := NewWatchlist(e)
	for _, c := range in.Containers {
		if _, ok := in.Hosts[c.HostID]; !ok || !c.Running || len(w.MatchImage(c)) == 0 {
			continue
		}
		it.ImageContainers++
		if c.NotAssessed != "" {
			it.ImageNotAssessed++
			it.NotAssessedWhy = appendUnique(it.NotAssessedWhy, c.NotAssessed)
		}
	}
	slices.Sort(it.NotAssessedWhy)
}

// unmatchedContainers counts the running containers of active hosts that
// are not assessed: a watched item's findings there are unknown.
func unmatchedContainers(in Input) int {
	n := 0
	for _, c := range in.Containers {
		if _, ok := in.Hosts[c.HostID]; ok && c.Running && c.NotAssessed != "" {
			n++
		}
	}
	return n
}

// unmatchedHosts counts the active hosts whose packages were not matched
// against advisory data (no inventory or no data for their release): a
// watched item's findings there are unknown, not absent.
func unmatchedHosts(in Input) int {
	n := 0
	for id := range in.Hosts {
		if st, ok := in.States[id]; !ok || st.Status != store.MatchMatched {
			n++
		}
	}
	return n
}
