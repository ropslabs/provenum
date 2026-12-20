package match

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Container package matching for Debian- and Ubuntu-based images (ADR
// 0015, M4 step 2.5, M3b). A container's packages are matched like a
// host's, in their own scope (the container's workload), with the
// distribution and release of the container's own os-release, which may
// differ from the host's: a Debian container on an Ubuntu host is matched
// with Debian's data, an Ubuntu container on a Debian host with
// Canonical's.
//
// What differs from a host:
//   - No apt lists: a container's lists are usually deleted, and an
//     upgrade inside a container does not survive it. A fix is "published":
//     pulling or rebuilding the image brings it (ContainerFixReason);
//     whether a newer image exists is not known before ROADMAP M5. No
//     action is created for it yet: the container action kinds
//     (image-refresh, image-rebuild) come with M3b, and the actions skip
//     container scopes.
//   - A fix only Ubuntu Pro has is in no public image: pulling or
//     rebuilding one does not bring it, so the finding is "affected" (no
//     fix for the container), with the reason reasonProImage and Ubuntu
//     Pro's fixed version. Only an image built with Ubuntu Pro attached
//     has it; such an image's version is then simply fixed.
//   - The origin of a package is told by its version only (origin.go).
//   - The use of a package inside a container is not recorded.
//   - The kernel is the host's: kernel packages in a container are not
//     matched (Canonical's kernel rows are read for the running kernel
//     only, ubuntukernel.go).
//   - A container that is not assessed (its packages not collected, an OS
//     Provenum does not match, its release not imported) keeps its findings
//     as they are: unknown is not absent (principle 8). The findings of a
//     container that is gone close.

// ContainerFixReason is why a container's fix is published, not
// installable: it comes with the image.
func ContainerFixReason(d Distro) string {
	return "fixed in " + d.Name() + ": pull or rebuild the image (container packages are not upgraded in place)"
}

// reasonProImage is why a container has no fix where only Ubuntu Pro
// has one: pulling or rebuilding a public image does not bring it.
const reasonProImage = reasonProOnly + ": not in the public images; only an image built with Ubuntu Pro attached has it"

// reasonContainerGone closes the findings of a container that is gone.
const reasonContainerGone = "container removed"

// Why a container is not assessed.
const (
	ContainerNotCollected = "container packages not collected"
	ContainerNotMatched   = "no vulnerability data for the container's OS yet"
)

// ContainerNoRelease says that the advisory data of a container's
// distribution has not imported its release (or is not loaded).
func ContainerNoRelease(d Distro) string {
	return "no vulnerability data for the container's " + d.Name() + " release"
}

// ContainerReleases tells which containers are assessed: the releases each
// distribution's advisory data imported.
type ContainerReleases struct {
	codenames map[string]string // Debian's version IDs -> codenames
	debian    []string          // the tracker's releases (codenames)
	ubuntu    []string          // ubuntu-osv's releases (VERSION_IDs)
}

// NewContainerReleases prepares ContainerReleases from Debian's cycles on
// endoflife.date and the feed states (by feed name).
func NewContainerReleases(debianEOL []store.EOLRelease, states map[string]store.FeedState) ContainerReleases {
	return ContainerReleases{codenames: DebianCodenames(debianEOL), debian: states[TrackerFeed].Releases,
		ubuntu: states[DistroUbuntu.Feed()].Releases}
}

// Of returns a container's distribution and its release as the advisory
// data names it (Debian's codename from the os-release, else its version
// ID through the codenames: "12" -> "bookworm"; Ubuntu's VERSION_ID,
// 24.04), or why it is not assessed.
func (r ContainerReleases) Of(w store.Workload) (Distro, string, string) {
	if w.InventoryStatus != "ok" {
		return Distro{}, "", ContainerNotCollected
	}
	d, ok := DistroOf(w.OSID)
	if !ok {
		return Distro{}, "", ContainerNotMatched
	}
	release, releases := w.OSVersionID, r.ubuntu
	if !d.Ubuntu() {
		release, releases = w.OSCodename, r.debian
		if release == "" {
			release = r.codenames[w.OSVersionID] // scanned before the codename was kept
		}
	}
	if release == "" || !slices.Contains(releases, release) {
		return d, "", ContainerNoRelease(d)
	}
	return d, release, ""
}

// DebianCodenames maps Debian's version IDs to codenames from the
// endoflife.date cycles ("12" -> "bookworm").
func DebianCodenames(rows []store.EOLRelease) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		if r.Codename != "" {
			out[r.Release] = strings.ToLower(r.Codename)
		}
	}
	return out
}

// planContainers adds the findings and origins of the host's containers to
// ch.
func (s *Service) planContainers(v store.MatchView, ch *store.FindingChanges, now time.Time) error {
	states := map[string]store.FeedState{}
	for _, d := range []Distro{DistroDebian, DistroUbuntu} {
		st, err := v.FeedState(d.Feed())
		if err != nil {
			return err
		}
		if st.Gen != 0 {
			states[d.Feed()] = st
		}
	}
	ws, err := v.Workloads(store.WorkloadContainer)
	if err != nil {
		return err
	}
	live := map[int64]bool{}
	for _, w := range ws {
		live[w.ID] = true
	}
	// Findings of containers that are gone close.
	scopes, err := v.OpenScopes()
	if err != nil {
		return err
	}
	for _, sc := range scopes {
		if sc == 0 || live[sc] {
			continue
		}
		fs, err := v.Findings(sc)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if store.FindingOpen(f.State) {
				ch.Findings = append(ch.Findings, closeFinding(f, store.FindingPackageRemoved, reasonContainerGone, now))
			}
		}
	}
	if len(states) == 0 || len(ws) == 0 {
		return nil
	}
	eol, err := v.EOLReleases("debian")
	if err != nil {
		return err
	}
	releases := NewContainerReleases(eol, states)
	keys := slices.Sorted(maps.Keys(ws))
	for _, k := range keys {
		w := ws[k]
		d, release, why := releases.Of(w)
		if why != "" {
			continue
		}
		if err := s.planContainer(v, ch, w, d, release, states[d.Feed()], now); err != nil {
			return err
		}
	}
	return nil
}

// planContainer matches one container's packages with the data of its
// distribution d; release is as the data names it (bookworm, 24.04).
func (s *Service) planContainer(v store.MatchView, ch *store.FindingChanges, w store.Workload, d Distro, release string,
	feed store.FeedState, now time.Time) error {
	comps, err := v.Components(w.ID)
	if err != nil {
		return err
	}
	list := make([]store.Component, 0, len(comps))
	for _, c := range comps {
		list = append(list, c)
	}
	existing, err := v.Findings(w.ID)
	if err != nil {
		return err
	}
	assess := &s.assess
	if d.Ubuntu() {
		assess = &s.ubuntu
	}
	eco := d.Ecosystem(release)
	installed := Installed(list)
	sources := map[string]bool{}
	for src := range installed {
		sources[src] = true
	}
	open := map[string][]string{}
	for _, f := range existing {
		if store.FindingOpen(f.State) && f.Ecosystem == eco {
			sources[f.Source] = true
			open[f.Source] = append(open[f.Source], f.Advisory)
		}
	}
	srcs, err := assess.sources(v, feed.Gen, release, slices.Sorted(maps.Keys(sources)))
	if err != nil {
		return err
	}
	all := maps.Clone(installed)
	n := 0
	for _, bins := range installed {
		n += len(bins)
	}
	foreign, uncertain := splitOrigins(newOrigins(d, nil, func(src string) string { return newestDebian(srcs[src]) }, n), installed)
	if len(foreign) > 0 {
		list = slices.DeleteFunc(list, func(c store.Component) bool { _, ok := foreign[c.Ref()]; return ok })
	}
	*ch.Origins = append(*ch.Origins, originsOf(w.ID, foreign)...)
	in := DebianInput{Release: w.OSCodename, Distro: d, FeedRelease: release, Image: true, Components: list,
		AptUnknown: ContainerFixReason(d), Uncertain: uncertain, Usage: Usage{procUnknown: useContainer, privUnknown: useContainer}}
	if !d.Ubuntu() {
		in.Release, in.FeedRelease = release, ""
	}
	// The kernel is the host's: the rows of kernel sources (Debian's by
	// name; Canonical's data has none outside its kernel rows) are left out.
	in.Advisories = assess.relevantRows(srcs, installed, runningKernel{}, open, uncertain, kernelSource, nil)
	_, frozen := feed.Frozen(release)
	l := lifecycle{now: now, ecosystem: eco, release: release, distro: d, dpkgOK: true, installed: installed,
		notDebian: notFromDebian(d, all, foreign), outcomes: Debian(in), frozen: frozen, usage: in.Usage,
		listed: func(source, advisory string) bool { return listed(srcs, source, advisory) }}
	for _, f := range l.plan(existing) {
		f.Scope = w.ID
		ch.Findings = append(ch.Findings, f)
	}
	// Findings of an earlier release or distribution of the image.
	for _, f := range existing {
		if f.Ecosystem != eco && store.FindingOpen(f.State) {
			ch.Findings = append(ch.Findings, closeFinding(f, store.FindingPackageRemoved, reasonImageMoved(f.Ecosystem, eco), now))
		}
	}
	return nil
}

// reasonImageMoved closes the findings of an image's earlier release:
// "image moved from bookworm to trixie", "image moved from Debian
// bookworm to Ubuntu 24.04".
func reasonImageMoved(from, to string) string {
	fromDistro, fromRelease, _ := strings.Cut(from, ":")
	toDistro, toRelease, _ := strings.Cut(to, ":")
	if fromDistro == toDistro {
		return "image moved from " + fromRelease + " to " + toRelease
	}
	return "image moved from " + fromDistro + " " + fromRelease + " to " + toDistro + " " + toRelease
}

// useContainer: the use of a package inside a container is not recorded.
const useContainer = "use inside the container is not recorded"
