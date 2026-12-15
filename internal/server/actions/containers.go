package actions

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Container alerts (decided 2026-12-15): until the image actions of
// ROADMAP M3b, a running container with an open finding in CISA KEV (P0)
// or on the watchlist (P1) is an alert of its own on the summary, one per
// container: "Pull or rebuild image nginx:1.27 · web-01". It is not an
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
	// them in CISA KEV, Fixed with a fix in Debian.
	Advisories []string
	KEV        int
	Fixed      int
	Sources    []string // "openssl (Debian bookworm)", sorted
	// Search is what the search shows the alert's evidence for: the
	// source package of its first advisory in CISA KEV, else of its first
	// watched one; no advisory ID (ADR 0014). The search lists the
	// container's package with its open advisories.
	Search string
}

// ContainerInfo is what the container alerts need of a container
// workload.
type ContainerInfo struct {
	HostID  string
	Name    string
	Image   string
	Running bool
}

// ContainerInfos turns container workloads into Input.Containers.
func ContainerInfos(ws []store.HostWorkload) map[int64]ContainerInfo {
	out := make(map[int64]ContainerInfo, len(ws))
	for _, w := range ws {
		out[w.ID] = ContainerInfo{HostID: w.HostID, Name: w.Name, Image: w.Image, Running: w.State == "running"}
	}
	return out
}

// containerPart is what a group's findings in one container contribute.
type containerPart struct {
	hostID string
	advs   map[string]*containerAdv
}

type containerAdv struct {
	kev     bool
	fixed   bool
	watched []string // watch labels
	sources []string
}

// addContainer counts a container finding that makes an alert: open, not
// unconfirmed, in CISA KEV (not unimportant to Debian) or watched.
func (p *part) addContainer(in Input, f store.Finding) {
	if unconfirmedReason(f, in.Data) != "" {
		return
	}
	_, inKEV := in.Data.KEV[f.Advisory]
	inKEV = inKEV && !unimportant(f.Urgency)
	watched := in.Data.Watch.Match(f)
	if !inKEV && len(watched) == 0 {
		return
	}
	c := p.containers[f.Scope]
	if c == nil {
		c = &containerPart{hostID: f.HostID, advs: map[string]*containerAdv{}}
		p.containers[f.Scope] = c
	}
	a := c.advs[f.Advisory]
	if a == nil {
		a = &containerAdv{}
		c.advs[f.Advisory] = a
	}
	a.kev = a.kev || inKEV
	a.fixed = a.fixed || f.State == store.FindingFixPublished || f.State == store.FindingFixAvailable
	for _, e := range watched {
		a.watched = appendUnique(a.watched, WatchLabel(e))
	}
	a.sources = appendUnique(a.sources, f.Source+" ("+ecosystemLabel(f.Ecosystem)+")")
}

// containerAlerts merges the container parts of every group into one
// alert per running container of an active host, most urgent first.
func containerAlerts(in Input, parts map[store.Group]*part) []ContainerAlert {
	byScope := map[int64]map[string]*containerAdv{}
	hostOf := map[int64]string{}
	for _, p := range parts {
		for scope, c := range p.containers {
			if byScope[scope] == nil {
				byScope[scope] = map[string]*containerAdv{}
			}
			hostOf[scope] = c.hostID
			for adv, a := range c.advs {
				m := byScope[scope][adv]
				if m == nil {
					m = &containerAdv{}
					byScope[scope][adv] = m
				}
				m.kev, m.fixed = m.kev || a.kev, m.fixed || a.fixed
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
		out = append(out, containerAlert(in, info, advs))
	}
	slices.SortFunc(out, func(a, b ContainerAlert) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.KEV, a.KEV),
			cmp.Compare(len(b.Advisories), len(a.Advisories)), strings.Compare(a.Host, b.Host),
			strings.Compare(a.Container, b.Container))
	})
	return out
}

func containerAlert(in Input, info ContainerInfo, advs map[string]*containerAdv) ContainerAlert {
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
		if x.fixed {
			a.Fixed++
		}
		for _, w := range x.watched {
			watched = appendUnique(watched, w)
		}
		if len(x.watched) > 0 && watchedSource == "" {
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
	n := len(a.Advisories)
	switch {
	case a.Fixed == n:
		a.Title = "Pull or rebuild image " + image + " · " + a.Host
		a.Why = append(a.Why, "fixed in Debian: pull or rebuild the image (container packages are not upgraded in place)")
	case a.Fixed > 0:
		a.Title = "Pull or rebuild image " + image + " · " + a.Host
		a.Why = append(a.Why, fmt.Sprintf("fixed in Debian for %d of %d: pull or rebuild the image; no fix in Debian yet for %d", a.Fixed, n, n-a.Fixed))
	default:
		a.Title = "Mitigate in image " + image + " · " + a.Host + ": no fix in Debian yet"
		a.Why = append(a.Why, "no fix in Debian yet: pulling or rebuilding the image does not help")
	}
	a.Search = watchedSource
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
