package actions

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Container alerts (decided 2026-12-15): until the image actions of
// ROADMAP M3b, a running container with an open finding in CISA KEV (P0)
// or on the watchlist (P1: its CVE, its package, or the container's image)
// is an alert of its own on the summary, one per container: "Pull or
// rebuild image nginx:1.27 · web-01". It is not an
// action: it has no plan, no approval and no state of its own, and the
// action queue and its counts are unchanged; the summary counts it with
// the alerts. Unconfirmed findings and KEV advisories Debian rates
// unimportant make none (ADR 0010), as on hosts. A stopped container makes
// none: its findings stay in the search.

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
	// Advisories make the alert (in CISA KEV or watched), sorted; KEV of
	// them in CISA KEV, Fixed with a fix in the container's distribution
	// (Debian, Ubuntu), Pro with a fix only Ubuntu Pro has (in no public
	// image: no fix for the container).
	Advisories []string
	KEV        int
	Fixed      int
	Pro        int
	Sources    []string // "openssl (Debian bookworm)", sorted
	// Search is what the search shows the alert's evidence for: the
	// source package of its first advisory in CISA KEV, else of its first
	// one a CVE or package entry watches, else (an image entry watching
	// all) the source with the most advisories fixed in Debian; no
	// advisory ID (ADR 0014). The search lists the container's package
	// with its open advisories.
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

// containerPart is what a group's findings in one container contribute.
type containerPart struct {
	hostID string
	distro match.Distro // of its findings' ecosystem
	advs   map[string]*containerAdv
}

type containerAdv struct {
	kev     bool
	fixed   bool
	pro     bool     // fixed only in Ubuntu Pro, in no public image
	watched []string // watch labels
	item    bool     // watched by a CVE or package entry, not only by an image entry
	sources []string
}

// addContainer counts an open container finding for the watchlist when
// watched, and for the container alerts when it makes one: not
// unconfirmed, in CISA KEV (not unimportant to Debian) or watched.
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
	_, inKEV := in.Data.KEV[f.Advisory]
	inKEV = inKEV && !unimportant(f.Urgency)
	if !inKEV && len(watched) == 0 {
		return
	}
	c := p.containers[f.Scope]
	if c == nil {
		c = &containerPart{hostID: f.HostID, distro: match.DistroOfEcosystem(f.Ecosystem), advs: map[string]*containerAdv{}}
		p.containers[f.Scope] = c
	}
	a := c.advs[f.Advisory]
	if a == nil {
		a = &containerAdv{}
		c.advs[f.Advisory] = a
	}
	a.kev = a.kev || inKEV
	a.fixed = a.fixed || f.State == store.FindingFixPublished || f.State == store.FindingFixAvailable
	a.pro = a.pro || (f.State == store.FindingAffected && len(f.Reasons) > 0 && match.ProOnly(f.Reasons[0]))
	for _, e := range watched {
		a.watched = appendUnique(a.watched, WatchLabel(e))
		a.item = a.item || e.Kind != store.WatchImage
	}
	a.sources = appendUnique(a.sources, f.Source+" ("+ecosystemLabel(f.Ecosystem)+")")
}

// containerAlerts merges the container parts of every group into one
// alert per running container of an active host, most urgent first.
func containerAlerts(in Input, parts map[store.Group]*part) []ContainerAlert {
	byScope := map[int64]map[string]*containerAdv{}
	hostOf := map[int64]string{}
	distroOf := map[int64]match.Distro{}
	for _, p := range parts {
		for scope, c := range p.containers {
			if byScope[scope] == nil {
				byScope[scope] = map[string]*containerAdv{}
			}
			hostOf[scope], distroOf[scope] = c.hostID, c.distro
			for adv, a := range c.advs {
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
	for scope, advs := range byScope {
		info, ok := in.Containers[scope]
		if !ok || !info.Running || info.HostID != hostOf[scope] {
			continue
		}
		if _, ok := in.Hosts[info.HostID]; !ok {
			continue
		}
		out = append(out, containerAlert(in, info, distroOf[scope], advs))
	}
	slices.SortFunc(out, func(a, b ContainerAlert) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.KEV, a.KEV),
			cmp.Compare(len(b.Advisories), len(a.Advisories)), strings.Compare(a.Host, b.Host),
			strings.Compare(a.Container, b.Container))
	})
	return out
}

// containerAlert is the alert of one container whose findings are in the
// data of distribution d.
func containerAlert(in Input, info ContainerInfo, d match.Distro, advs map[string]*containerAdv) ContainerAlert {
	a := ContainerAlert{Priority: 1, HostID: info.HostID, Host: hostLabel(in, info.HostID), Container: info.Name,
		Image: info.Image, Advisories: slices.Sorted(maps.Keys(advs))}
	image := info.Image
	if image == "" {
		image = info.Name
	}
	var kevIDs, kevSources, watched []string
	var watchedSource string
	fixedBy := map[string]int{} // source -> advisories fixed in the distribution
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
		if x.fixed {
			a.Fixed++
		}
		if x.pro && !x.fixed {
			a.Pro++
		}
		for _, w := range x.watched {
			watched = appendUnique(watched, w)
		}
		if x.item && watchedSource == "" {
			watchedSource = sourceName(x.sources[0])
		}
		if x.fixed {
			fixedBy[sourceName(x.sources[0])]++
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
	// What has no fix for the container: none in the distribution yet, or
	// only in Ubuntu Pro, which no public image has.
	var rest []string
	if k := n - a.Fixed - a.Pro; k > 0 {
		rest = append(rest, fmt.Sprintf("no fix in %s yet for %d", name, k))
	}
	if a.Pro > 0 {
		rest = append(rest, fmt.Sprintf("fix only in Ubuntu Pro (in no public image) for %d", a.Pro))
	}
	switch {
	case a.Fixed == n:
		a.Title = "Pull or rebuild image " + image + " · " + a.Host
		a.Why = append(a.Why, match.ContainerFixReason(d))
	case a.Fixed > 0:
		a.Title = "Pull or rebuild image " + image + " · " + a.Host
		a.Why = append(a.Why, fmt.Sprintf("fixed in %s for %d of %d: pull or rebuild the image; %s", name, a.Fixed, n, strings.Join(rest, ", ")))
	case a.Pro == n:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": fix only in Ubuntu Pro"
		a.Why = append(a.Why, "fix only in Ubuntu Pro (ESM): in no public image, so pulling or rebuilding does not help; an image built with Ubuntu Pro attached has it")
	case a.Pro > 0:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": no fix in a public image"
		a.Why = append(a.Why, strings.Join(rest, ", ")+": pulling or rebuilding the image does not help")
	default:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": no fix in " + name + " yet"
		a.Why = append(a.Why, "no fix in "+name+" yet: pulling or rebuilding the image does not help")
	}
	a.Search = watchedSource
	if a.Search == "" {
		a.Search = mostFixed(fixedBy, a.Sources)
	}
	if len(kevIDs) > 0 {
		a.Search = sourceName(advs[kevIDs[0]].sources[0])
	}
	return a
}

// mostFixed is the source with the most advisories fixed in the
// container's distribution, the
// first by name among equals; without any, the first source.
func mostFixed(fixedBy map[string]int, sources []string) string {
	best := ""
	for _, src := range slices.Sorted(maps.Keys(fixedBy)) {
		if best == "" || fixedBy[src] > fixedBy[best] {
			best = src
		}
	}
	if best == "" && len(sources) > 0 {
		best = sourceName(sources[0])
	}
	return best
}

// sourceName: "openssl (Debian bookworm)" → "openssl".
func sourceName(s string) string {
	name, _, _ := strings.Cut(s, " (")
	return name
}
