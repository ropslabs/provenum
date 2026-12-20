package match

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Container package matching for Debian-based images (ADR 0015, M4 step
// 2.5). A container's packages are matched like a host's, in their own
// scope (the container's workload), with the release of the container's
// own os-release, which may differ from the host's: a Debian container on
// an Ubuntu host is matched too.
//
// What differs from a host:
//   - No apt lists: a container's lists are usually deleted, and an
//     upgrade inside a container does not survive it. A fix is "published":
//     pulling or rebuilding the image brings it (ReasonContainerFix); whether
//     a newer image exists is not known before ROADMAP M5. No action is
//     created for it yet: the container action kinds (image-refresh,
//     image-rebuild) come with M3b, and the actions skip container scopes.
//   - The origin of a package is told by its version only (origin.go).
//   - The use of a package inside a container is not recorded.
//   - A container that is not assessed (its packages not collected, not
//     Debian, its release not imported) keeps its findings as they are:
//     unknown is not absent (principle 8). The findings of a container that
//     is gone close.

// ReasonContainerFix is why a container's fix is published, not
// installable: it comes with the image.
const ReasonContainerFix = "fixed in Debian: pull or rebuild the image (container packages are not upgraded in place)"

// reasonContainerGone closes the findings of a container that is gone.
const reasonContainerGone = "container removed"

// Why a container is not assessed.
const (
	ContainerNotCollected = "container packages not collected"
	ContainerNotDebian    = "no vulnerability data for the container's OS yet"
	ContainerNoRelease    = "no vulnerability data for the container's Debian release"
)

// ContainerRelease returns the Debian codename of a container (from its
// os-release, else its version ID through codenames: "12" -> "bookworm"),
// or why it is not assessed. releases are the imported ones.
func ContainerRelease(w store.Workload, codenames map[string]string, releases []string) (string, string) {
	switch {
	case w.InventoryStatus != "ok":
		return "", ContainerNotCollected
	case w.OSID != "debian":
		return "", ContainerNotDebian
	}
	r := w.OSCodename
	if r == "" {
		r = codenames[w.OSVersionID] // scanned before the codename was kept
	}
	if r == "" || !slices.Contains(releases, r) {
		return "", ContainerNoRelease
	}
	return r, ""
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
	feed, err := v.FeedState(TrackerFeed)
	if err != nil {
		return err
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
	if feed.Gen == 0 || len(ws) == 0 {
		return nil
	}
	eol, err := v.EOLReleases("debian")
	if err != nil {
		return err
	}
	codenames := DebianCodenames(eol)
	keys := slices.Sorted(maps.Keys(ws))
	for _, k := range keys {
		w := ws[k]
		release, why := ContainerRelease(w, codenames, feed.Releases)
		if why != "" {
			continue
		}
		if err := s.planContainer(v, ch, w, release, feed, now); err != nil {
			return err
		}
	}
	return nil
}

// planContainer matches one container's packages.
func (s *Service) planContainer(v store.MatchView, ch *store.FindingChanges, w store.Workload, release string,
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
	eco := Ecosystem(release)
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
	srcs, err := s.assess.sources(v, feed.Gen, release, slices.Sorted(maps.Keys(sources)))
	if err != nil {
		return err
	}
	all := maps.Clone(installed)
	n := 0
	for _, bins := range installed {
		n += len(bins)
	}
	foreign, uncertain := splitOrigins(newOrigins(DistroDebian, nil, func(src string) string { return newestDebian(srcs[src]) }, n), installed)
	if len(foreign) > 0 {
		list = slices.DeleteFunc(list, func(c store.Component) bool { _, ok := foreign[c.Ref()]; return ok })
	}
	*ch.Origins = append(*ch.Origins, originsOf(w.ID, foreign)...)
	in := DebianInput{Release: release, Components: list, AptUnknown: ReasonContainerFix, Uncertain: uncertain,
		Usage: Usage{procUnknown: useContainer, privUnknown: useContainer}}
	in.Advisories = s.assess.relevantRows(srcs, installed, runningKernel{}, open, uncertain, kernelSource)
	frozen := false
	if _, ok := feed.Frozen(release); ok {
		frozen = true
	}
	l := lifecycle{now: now, ecosystem: eco, release: release, dpkgOK: true, installed: installed,
		notDebian: notFromDebian(DistroDebian, all, foreign), outcomes: Debian(in), frozen: frozen, usage: in.Usage,
		listed: func(source, advisory string) bool { return listed(srcs, source, advisory) }}
	for _, f := range l.plan(existing) {
		f.Scope = w.ID
		ch.Findings = append(ch.Findings, f)
	}
	// Findings of an earlier release of the image.
	for _, f := range existing {
		if f.Ecosystem != eco && store.FindingOpen(f.State) {
			ch.Findings = append(ch.Findings, closeFinding(f, store.FindingPackageRemoved,
				"image moved from "+strings.TrimPrefix(f.Ecosystem, "Debian:")+" to "+release, now))
		}
	}
	return nil
}

// useContainer: the use of a package inside a container is not recorded.
const useContainer = "use inside the container is not recorded"
