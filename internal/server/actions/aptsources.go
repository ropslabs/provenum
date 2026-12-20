package actions

import (
	"fmt"
	"slices"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// aptSources makes one apt-sources action per cause in the host's package
// sources that keeps published fixes from being installable (ADR 0010,
// decided 2026-12-08). Its priority is the highest of the host's open
// fix_published findings; a cause with none of them makes no action, since
// nothing is missing. A finding counts for every cause of its host: the
// matcher cannot tell which of them blocks it. Ubuntu Pro is the exception
// (ADR 0012): enable-esm counts only the findings whose fix only Ubuntu Pro
// has, and the other causes do not count them.
func aptSources(in Input, hostID string, rs []rated) []store.Action {
	var out []store.Action
	for _, is := range in.States[hostID].Pending.AptSources {
		var waiting []rated
		for _, r := range rs {
			if r.f.State == store.FindingFixPublished && waitsFor(r.f, is) {
				waiting = append(waiting, r)
			}
		}
		if len(waiting) > 0 {
			out = append(out, aptSourcesAction(in, hostID, is, waiting))
		}
	}
	return out
}

// waitsFor reports whether a fix_published finding waits for a cause in
// the package sources.
func waitsFor(f store.Finding, is store.AptIssue) bool {
	return (is.Variant == store.AptEnableESM) == proWaiting(f)
}

// proWaiting: the finding's fix is only in Ubuntu Pro, which the host does
// not have (its first reason says so: match.ProOnly).
func proWaiting(f store.Finding) bool {
	return len(f.Reasons) > 0 && match.ProNotEnabled(f.Reasons[0])
}

// aptSourcesAction is the action of one cause with the findings waiting
// for it.
func aptSourcesAction(in Input, hostID string, is store.AptIssue, waiting []rated) store.Action {
	bySource := map[string][]string{} // source -> advisories
	t := store.ActionTarget{HostID: hostID, Priority: P3}
	inUse := 0
	for _, r := range waiting {
		t.Findings = append(t.Findings, r.f.ID)
		t.Priority = min(t.Priority, r.p)
		if !slices.Contains(bySource[r.f.Source], r.f.Advisory) {
			bySource[r.f.Source] = append(bySource[r.f.Source], r.f.Advisory)
		}
		if r.f.Usage.InUse == store.UsageYes || r.f.Usage.Privileged == store.UsageYes {
			inUse = 1
		}
	}
	sources := make([]string, 0, len(bySource))
	advisories := 0
	for src, advs := range bySource {
		sources = append(sources, src)
		advisories += len(advs)
	}
	slices.Sort(sources)
	var waits []string
	for _, src := range sources {
		advs := bySource[src]
		waits = append(waits, fmt.Sprintf("%s (%d %s)", src, len(advs), advisoryNoun(advs))) // level 2: counts (ADR 0014)
	}

	a := store.Action{
		Key:      store.ActionAptSources + ":" + is.Variant + ":" + hostID,
		Kind:     store.ActionAptSources,
		Variant:  is.Variant,
		Priority: t.Priority,
		InUse:    inUse,
	}
	tg := t
	tg.Findings = slices.Clone(t.Findings)
	tg.Detail = []string{is.Reason, "fixes waiting: " + list(waits)}
	a.Targets = []store.ActionTarget{tg}
	a.Reasons = append([]string{is.Reason}, topReasons(waiting, a.Priority, 1)...)
	a.Reasons = append(a.Reasons, in.Notes...)
	host := hostLabel(in, hostID)
	a.Effect = fixesLabel(advisories)
	switch is.Variant {
	case store.AptRefresh:
		a.Title = "Refresh package lists · " + host
	case store.AptAddSecurity:
		a.Title = fmt.Sprintf("Add security repository %s · %s", is.Suite, host)
	case store.AptEnableESM:
		a.Title = "Enable Ubuntu Pro (ESM) · " + host
	default:
		a.Title = "Fix package sources · " + host
	}
	return a
}

// fixesLabel: "1 fix waiting", "23 fixes waiting": published fixes the
// sources do not offer.
func fixesLabel(n int) string {
	if n == 1 {
		return "1 fix waiting"
	}
	return fmt.Sprintf("%d fixes waiting", n)
}
