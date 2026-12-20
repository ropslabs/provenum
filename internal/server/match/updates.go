package match

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// PendingUpdates lists what apt upgrade would install on a host (ADR 0015,
// routine updates): every installed binary package whose candidate in
// apt's lists is newer, whatever its findings: apt's candidate by the
// lists' priorities (a backports list only for a package installed from
// there); pins are not evaluated (as for findings, ADR 0010). A phased
// candidate (Ubuntu) counts, as apt list --upgradable lists it; it is
// marked, since apt upgrade may hold it back: whether it does on this host
// apt decides from the host's machine ID, which is not collected. Sorted
// by name and architecture.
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
		cand := candidate(c.Name, c.Arch, c.Version)
		if cand == "" || cand == c.Version {
			continue
		}
		iv, ok1 := parseVersion(c.Version)
		cv, ok2 := parseVersion(cand)
		if !ok1 || !ok2 || !less(iv, cv) {
			continue
		}
		out = append(out, store.PendingUpdate{Name: c.Name, Arch: c.Arch, Installed: c.Version, Candidate: cand, Source: c.SourceName,
			Phased: apt.phased(c.Name, c.Arch, cand)})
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
	u := &store.HostUpdates{Packages: len(pending), Incomplete: in.Apt.Unreadable(), ListsOutdated: listsOutdated(in)}
	for _, p := range pending {
		if strings.HasPrefix(p.Name, "linux-image-") {
			u.Reboot = true
		}
		if p.Phased != nil {
			u.Phased++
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

// listsOutdated says why apt's lists may not offer every update: the
// cause of a refresh-package-lists action (lists older than MaxListAge,
// or none for the release or its security suite), "" if there is none.
func listsOutdated(in DebianInput) string {
	for _, is := range aptIssues(in) {
		if is.Variant == store.AptRefresh {
			return is.Short
		}
	}
	return ""
}

// phased returns the Phased-Update-Percentage of a version in the lists,
// nil when it is not phased.
func (a *Apt) phased(name, arch, version string) *int {
	for _, v := range a.Available[name+":"+arch] {
		if v.Version == version && v.Phased != nil {
			n := *v.Phased
			return &n
		}
	}
	return nil
}

// UpdateStore is what ListUpdates reads (store.Store implements it).
type UpdateStore interface {
	SnapshotReader
	ComponentsByHost(ctx context.Context, hostID string, scope int64) ([]store.Component, error)
	FindingsByHost(ctx context.Context, hostID string) ([]store.Finding, error)
	KEV(ctx context.Context, ids []string) (map[string]store.KEVEntry, error)
	MatchStateByHost(ctx context.Context, hostID string) (store.MatchState, error)
}

// UpdateList is a host's routine updates at level 2 (ADR 0015, section 4):
// each package apt upgrade would install, whether it brings security
// fixes, and the restarts and reboot that follow.
type UpdateList struct {
	Updates []Update `json:"updates"`
	// Unknown says why the candidates are unknown (aptsources failed):
	// the list is then empty, never "up to date".
	Unknown string `json:"unknown,omitempty"`
	// Incomplete names apt lists that could not be read.
	Incomplete string `json:"incomplete,omitempty"`
	// ListsOutdated says why apt's lists may not offer every update
	// ("apt lists 199 days old"), from the host's match state: with no
	// pending updates the host is unknown, never up to date; with some,
	// more may be pending.
	ListsOutdated string `json:"lists_outdated,omitempty"`
	// RestartUnknown says why what uses the packages is unknown.
	RestartUnknown string `json:"restart_unknown,omitempty"`
	// Restart: everything that uses an upgrading package; Reboot: a
	// kernel image upgrades.
	Restart []string `json:"restart,omitempty"`
	Reboot  bool     `json:"reboot,omitempty"`
	// Security counts the packages that bring security fixes;
	// SecurityUnknown says why that cannot be told (no advisory data for
	// the release, not matched yet): then Security is 0 and means nothing.
	Security        int    `json:"security"`
	SecurityUnknown string `json:"security_unknown,omitempty"`
}

// Update is one pending package.
type Update struct {
	store.PendingUpdate
	// Advisories: the open advisories of its source the upgrade fixes
	// (a fix installable), KEV how many of them are in CISA KEV.
	Advisories []string `json:"advisories,omitempty"`
	KEV        int      `json:"kev,omitempty"`
	// UsedBy: units and processes to restart after the upgrade.
	UsedBy []string `json:"used_by,omitempty"`
	// Reboot: a kernel image, running after a reboot.
	Reboot bool `json:"reboot,omitempty"`
}

// ListUpdates computes a host's pending updates from its latest snapshot.
func ListUpdates(ctx context.Context, st UpdateStore, hostID string) (UpdateList, error) {
	in, err := LoadInput(ctx, st, hostID)
	if err != nil {
		return UpdateList{}, err
	}
	out := UpdateList{Updates: []Update{}}
	if in.Apt == nil {
		out.Unknown = in.AptUnknown
		return out, nil
	}
	out.Incomplete = in.Apt.Unreadable()
	comps, err := st.ComponentsByHost(ctx, hostID, 0)
	if err != nil {
		return UpdateList{}, fmt.Errorf("packages: %w", err)
	}
	findings, err := st.FindingsByHost(ctx, hostID)
	if err != nil {
		return UpdateList{}, fmt.Errorf("findings: %w", err)
	}
	fixes := map[string][]string{} // advisory source -> advisories with a fix installable
	var ids []string
	for _, f := range findings {
		if f.Scope != 0 || !store.FindingOpen(f.State) || f.State != store.FindingFixAvailable || f.Unconfirmed != "" ||
			len(f.Restart) > 0 || f.Reboot {
			continue // only what the upgrade itself fixes
		}
		if !slices.Contains(fixes[f.Source], f.Advisory) {
			fixes[f.Source] = append(fixes[f.Source], f.Advisory)
			ids = append(ids, f.Advisory)
		}
	}
	kev, err := st.KEV(ctx, ids)
	if err != nil {
		return UpdateList{}, fmt.Errorf("kev: %w", err)
	}
	state, err := st.MatchStateByHost(ctx, hostID)
	if err == nil && state.Pending.Updates != nil {
		// Its age is measured when the host is matched, against the
		// configured apt_lists_max_age.
		out.ListsOutdated = state.Pending.Updates.ListsOutdated
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		out.SecurityUnknown = "not matched yet"
	case err != nil:
		return UpdateList{}, fmt.Errorf("match state: %w", err)
	case state.Status != store.MatchMatched && len(state.Gaps) > 0:
		out.SecurityUnknown = state.Gaps[0].Short
	case state.Status != store.MatchMatched:
		out.SecurityUnknown = "not matched"
	}
	for _, p := range PendingUpdates(comps, in.Apt) {
		u := Update{PendingUpdate: p, Reboot: isImage(p.Name), UsedBy: in.Usage.inUse[p.Name]}
		if advs := fixes[AdvisorySource(p.Source)]; len(advs) > 0 {
			u.Advisories = slices.Sorted(slices.Values(advs))
			for _, a := range advs {
				if _, ok := kev[a]; ok {
					u.KEV++
				}
			}
			out.Security++
		}
		out.Reboot = out.Reboot || u.Reboot
		for _, by := range u.UsedBy {
			if !slices.Contains(out.Restart, by) {
				out.Restart = append(out.Restart, by)
			}
		}
		out.Updates = append(out.Updates, u)
	}
	slices.Sort(out.Restart)
	if !in.Usage.procKnown && len(out.Updates) > 0 {
		out.RestartUnknown = in.Usage.procUnknown
	}
	return out, nil
}
