package actions

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Container alerts (decided 2026-12-15; since the image actions of
// ROADMAP M3b PR 7, decided 2026-12-21, only for what no image fixes): a
// running container with an open finding in CISA KEV (P0) or on the
// watchlist (P1: its CVE, its package, or the container's image) that no
// image action fixes, because its distribution has no fix yet or only
// Ubuntu Pro has one, is an alert of its own on the summary, one per
// container: "Mitigate in image nginx:1.27 · web-01: no fix in Debian
// yet". It is the containers' counterpart of the hosts' known exploited
// vulnerabilities without a fix. It is not an action: it has no plan, no
// approval and no state of its own; the summary counts it with the
// alerts. Unconfirmed findings and KEV advisories the distribution rates
// unimportant make none (ADR 0010), as on hosts. A stopped container makes
// none: its findings stay in the search. What an image fixes is an image
// action (images.go).

// ContainerAlert is one running container with findings that make an
// alert.
type ContainerAlert struct {
	Priority  int // 0 or 1
	HostID    string
	Host      string
	Container string // the container's name
	Image     string // the image reference it was started from
	// Title says what to do: "Pull or rebuild image nginx:1.27 · web-01".
	Title string
	// Why: the reasons, without advisory IDs (ADR 0014): "1 CVE in CISA
	// KEV (openssl)", "on the watchlist: package openssl", "fixed in Debian:
	// pull or rebuild the image".
	Why []string
	// Advisories make the alert (in CISA KEV or watched, no fix in a
	// public image), sorted; KEV of them in CISA KEV, Pro with a fix only
	// Ubuntu Pro has (in no public image: no fix for the container).
	Advisories []string
	KEV        int
	Pro        int
	Sources    []string // "openssl (Debian bookworm)", sorted
	// Search is what the search shows the alert's evidence for: the
	// source package of its first advisory in CISA KEV, else of its first
	// one a CVE or package entry watches, else (an image entry watching
	// all) the first source; no advisory ID (ADR 0014). The search lists
	// the container's package with its open advisories.
	Search string
}

// ContainerInfo is what the container alerts need of a container
// workload.
type ContainerInfo struct {
	HostID      string
	Name        string
	Image       string // the reference it was started from
	ImageID     string
	RepoDigests []string
	Running     bool
	// NotAssessed says why its packages are not matched (not collected,
	// an OS Provenum does not match, no data for its release): what it
	// holds is unknown.
	NotAssessed string
}

// ContainerInfoOf is what the container alerts and the watchlist need of a
// container workload.
func ContainerInfoOf(w store.HostWorkload) ContainerInfo {
	return ContainerInfo{HostID: w.HostID, Name: w.Name, Image: w.Image, ImageID: w.ImageID, RepoDigests: w.RepoDigests,
		Running: w.State == "running"}
}

// ContainerInfos turns container workloads into Input.Containers;
// notAssessed says why a container is not assessed ("" when it is; nil:
// every container is).
func ContainerInfos(ws []store.HostWorkload, notAssessed func(store.Workload) string) map[int64]ContainerInfo {
	out := make(map[int64]ContainerInfo, len(ws))
	for _, w := range ws {
		c := ContainerInfoOf(w)
		if notAssessed != nil {
			c.NotAssessed = notAssessed(w.Workload)
		}
		out[w.ID] = c
	}
	return out
}

// containerPart is what a group's findings in one container contribute
// when one is fixed or can make an alert: the fixed advisories as a plain
// list and the few that can make a container alert in full. A fleet has
// thousands of containers with hundreds of advisories each, mostly without
// a fix, and the parts stay in memory between recomputes: those without a
// fix are only counted (part.containerOpen).
type containerPart struct {
	hostID string
	fixed  []string // fixed in the container's distribution: an image action closes them
	ids    []int64  // their findings
	// alert: the advisories in CISA KEV or on the watchlist (nil: none).
	alert map[string]*containerAdv
}

// openCount counts a group's open, confirmed advisories in one container
// that have no fix in a public image.
type openCount struct {
	open uint16 // no fix in the distribution yet, or only in Ubuntu Pro
	pro  uint16 // of open: fixed only in Ubuntu Pro (ESM)
}

// containerAdv is an advisory in a container that is in CISA KEV or on the
// watchlist: what the container alert and the image action's rating need.
type containerAdv struct {
	kev     bool     // in CISA KEV, not unimportant to the distribution
	fixed   bool     // fixed in the container's distribution: an image action closes it
	pro     bool     // fixed only in Ubuntu Pro, in no public image
	watch   string   // why it is watched ("on the watchlist: …"); "" not watched
	watched []string // watch labels
	item    bool     // watched by a CVE or package entry, not only by an image entry
	sources []string
}

// addContainer counts an open container finding for the watchlist when
// watched, and, when confirmed, for the image actions and container
// alerts.
func (p *part) addContainer(in Input, f store.Finding) {
	reason := unconfirmedReason(f, in.Data)
	watched := in.Data.Watch.MatchContainer(f, in.Containers[f.Scope])
	if len(watched) > 0 {
		state := watchAction // fixed in the distribution: pull or rebuild the image
		switch {
		case reason != "":
			state = watchUnconfirmed
		case f.State == store.FindingAffected:
			state = watchNoFix
		}
		p.addWatched(in, f, watched, state)
	}
	if reason != "" {
		return
	}
	adv := in.Data.intern.s(f.Advisory)
	fixed := f.State == store.FindingFixPublished || f.State == store.FindingFixAvailable
	pro := !fixed && len(f.Reasons) > 0 && match.ProOnly(f.Reasons[0])
	if !fixed {
		n := p.containerOpen[f.Scope]
		n.open = min(n.open+1, math.MaxUint16-1)
		if pro {
			n.pro = min(n.pro+1, math.MaxUint16-1)
		}
		p.containerOpen[f.Scope] = n
	}
	_, inKEV := in.Data.KEV[f.Advisory]
	inKEV = inKEV && !unimportant(f.Urgency)
	if !fixed && !inKEV && len(watched) == 0 {
		return
	}
	c := p.containers[f.Scope]
	if c == nil {
		c = &containerPart{hostID: in.Data.intern.s(f.HostID)}
		p.containers[f.Scope] = c
	}
	if fixed {
		c.fixed = append(c.fixed, adv)
		c.ids = append(c.ids, f.ID)
		if f.Urgency != "" {
			p.urgency[adv] = in.Data.intern.s(f.Urgency)
		}
	}
	if !inKEV && len(watched) == 0 {
		return
	}
	if c.alert == nil {
		c.alert = map[string]*containerAdv{}
	}
	a := c.alert[adv]
	if a == nil {
		a = &containerAdv{}
		c.alert[adv] = a
	}
	a.kev, a.fixed, a.pro = a.kev || inKEV, a.fixed || fixed, a.pro || pro
	if len(watched) > 0 && a.watch == "" {
		a.watch = in.Data.intern.s(watchReason(watched))
	}
	for _, e := range watched {
		a.watched = appendUnique(a.watched, WatchLabel(e))
		a.item = a.item || e.Kind != store.WatchImage
	}
	a.sources = appendUnique(a.sources, in.Data.intern.s(f.Source+" ("+ecosystemLabel(f.Ecosystem)+")"))
}

// running returns the container of scope when it runs on an active host
// and the findings (of hostID) are its own.
func running(in Input, scope int64, hostID string) (ContainerInfo, bool) {
	info, ok := in.Containers[scope]
	if !ok || !info.Running || info.HostID != hostID {
		return info, false
	}
	_, ok = in.Hosts[info.HostID]
	return info, ok
}

// sortedGroups orders the parts' groups, so that merging them does not
// depend on map order.
func sortedGroups(parts map[store.Group]*part) []store.Group {
	return slices.SortedFunc(maps.Keys(parts), func(a, b store.Group) int {
		return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Source, b.Source))
	})
}

// containerAlerts makes one alert per running container of an active host
// with advisories in CISA KEV or on the watchlist that no image action
// fixes, most urgent first.
func containerAlerts(in Input, parts map[store.Group]*part) []ContainerAlert {
	byScope := map[int64]map[string]*containerAdv{}
	distro := map[int64]match.Distro{}
	for _, g := range sortedGroups(parts) {
		for scope, c := range parts[g].containers {
			if len(c.alert) == 0 {
				continue
			}
			if _, ok := running(in, scope, c.hostID); !ok {
				continue
			}
			if byScope[scope] == nil {
				byScope[scope] = map[string]*containerAdv{}
				distro[scope] = match.DistroOfEcosystem(g.Ecosystem)
			}
			for adv, a := range c.alert {
				m := byScope[scope][adv]
				if m == nil {
					m = &containerAdv{}
					byScope[scope][adv] = m
				}
				m.kev, m.fixed, m.pro, m.item = m.kev || a.kev, m.fixed || a.fixed, m.pro || a.pro, m.item || a.item
				for _, w := range a.watched {
					m.watched = appendUnique(m.watched, w)
				}
				for _, s := range a.sources {
					m.sources = appendUnique(m.sources, s)
				}
			}
		}
	}
	var out []ContainerAlert
	for scope, all := range byScope {
		advs := map[string]*containerAdv{}
		for id, a := range all {
			if !a.fixed {
				advs[id] = a
			}
		}
		if len(advs) > 0 {
			out = append(out, containerAlert(in, in.Containers[scope], distro[scope], advs))
		}
	}
	slices.SortFunc(out, func(a, b ContainerAlert) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.KEV, a.KEV),
			cmp.Compare(len(b.Advisories), len(a.Advisories)), strings.Compare(a.Host, b.Host),
			strings.Compare(a.Container, b.Container))
	})
	return out
}

// containerAlert is the alert of one container whose findings are in the
// data of distribution d; advs have no fix in a public image.
func containerAlert(in Input, info ContainerInfo, d match.Distro, advs map[string]*containerAdv) ContainerAlert {
	a := ContainerAlert{Priority: 1, HostID: info.HostID, Host: hostLabel(in, info.HostID), Container: info.Name,
		Image: info.Image, Advisories: slices.Sorted(maps.Keys(advs))}
	image := info.Image
	if image == "" {
		image = info.Name
	}
	var kevIDs, kevSources, watched []string
	var watchedSource string
	for _, id := range a.Advisories {
		x := advs[id]
		for _, s := range x.sources {
			a.Sources = appendUnique(a.Sources, s)
		}
		if x.kev {
			a.KEV++
			kevIDs = append(kevIDs, id)
			for _, s := range x.sources {
				kevSources = appendUnique(kevSources, sourceName(s))
			}
		}
		if x.pro {
			a.Pro++
		}
		for _, w := range x.watched {
			watched = appendUnique(watched, w)
		}
		if x.item && watchedSource == "" {
			watchedSource = sourceName(x.sources[0])
		}
	}
	slices.Sort(a.Sources)
	slices.Sort(kevSources)
	slices.Sort(watched)
	if a.KEV > 0 {
		a.Priority = 0
		a.Why = append(a.Why, fmt.Sprintf("%d %s in CISA KEV (%s)", a.KEV, advisoryNoun(kevIDs), strings.Join(kevSources, ", ")))
	}
	if len(watched) > 0 {
		a.Why = append(a.Why, "on the watchlist: "+strings.Join(watched, ", "))
	}
	n, name := len(a.Advisories), d.Name()
	switch {
	case a.Pro == n:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": fix only in Ubuntu Pro"
		a.Why = append(a.Why, "fix only in Ubuntu Pro (ESM): in no public image, so pulling or rebuilding does not help; an image built with Ubuntu Pro attached has it")
	case a.Pro > 0:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": no fix in a public image"
		a.Why = append(a.Why, fmt.Sprintf("no fix in %s yet for %d, fix only in Ubuntu Pro (in no public image) for %d: pulling or rebuilding the image does not help",
			name, n-a.Pro, a.Pro))
	default:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": no fix in " + name + " yet"
		a.Why = append(a.Why, "no fix in "+name+" yet: pulling or rebuilding the image does not help")
	}
	a.Search = watchedSource
	if a.Search == "" && len(a.Sources) > 0 {
		a.Search = sourceName(a.Sources[0])
	}
	if len(kevIDs) > 0 {
		a.Search = sourceName(advs[kevIDs[0]].sources[0])
	}
	return a
}

// sourceName: "openssl (Debian bookworm)" → "openssl".
func sourceName(s string) string {
	name, _, _ := strings.Cut(s, " (")
	return name
}
