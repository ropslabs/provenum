package match

import (
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// PendingUpdates lists what apt upgrade would install on a host (ADR 0015,
// routine updates): every installed binary package whose candidate in
// apt's lists is newer, whatever its findings. Pins are not evaluated
// (as for findings, ADR 0010). Sorted by name and architecture.
func PendingUpdates(components []store.Component, apt *Apt) []store.PendingUpdate {
	if apt == nil {
		return nil
	}
	candidate := apt.candidates()
	var out []store.PendingUpdate
	for _, c := range components {
		if c.Kind != "deb" || !installedStates[c.Status] {
			continue
		}
		cand := candidate(c.Name, c.Arch)
		if cand == "" || cand == c.Version {
			continue
		}
		iv, ok1 := parseVersion(c.Version)
		cv, ok2 := parseVersion(cand)
		if !ok1 || !ok2 || !less(iv, cv) {
			continue
		}
		out = append(out, store.PendingUpdate{Name: c.Name, Arch: c.Arch, Installed: c.Version, Candidate: cand, Source: c.SourceName})
	}
	slices.SortFunc(out, func(a, b store.PendingUpdate) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.Arch, b.Arch)
	})
	return out
}

// hostUpdates sums up a host's pending updates for its match state: how
// many, what uses them (restart after the upgrade) and whether a kernel
// image is among them (reboot).
func hostUpdates(components []store.Component, in DebianInput) *store.HostUpdates {
	if in.Apt == nil {
		return &store.HostUpdates{Unknown: in.AptUnknown}
	}
	pending := PendingUpdates(components, in.Apt)
	u := &store.HostUpdates{Packages: len(pending), Incomplete: in.Apt.Unreadable()}
	for _, p := range pending {
		if strings.HasPrefix(p.Name, "linux-image-") {
			u.Reboot = true
		}
		for _, by := range in.Usage.inUse[p.Name] {
			if !slices.Contains(u.Restart, by) {
				u.Restart = append(u.Restart, by)
			}
		}
	}
	slices.Sort(u.Restart)
	if !in.Usage.procKnown && len(pending) > 0 {
		u.RestartUnknown = in.Usage.procUnknown
	}
	return u
}
