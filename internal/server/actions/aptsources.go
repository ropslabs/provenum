package actions

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/ropslabs/provenum/internal/server/store"
)

// aptSources makes one apt-sources action per cause in the host's package
// sources that keeps published fixes from being installable (ADR 0010,
// decided 2026-12-08). Its priority is the highest of the host's open
// fix_published findings; a cause with none of them makes no action, since
// nothing is missing. A finding counts for every cause of its host: the
// matcher cannot tell which of them blocks it.
func aptSources(in Input, hostID string, rs []rated) []store.Action {
	var waiting []rated
	for _, r := range rs {
		if r.f.State == store.FindingFixPublished {
			waiting = append(waiting, r)
		}
	}
	if len(waiting) == 0 {
		return nil
	}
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

	var out []store.Action
	for _, is := range in.States[hostID].Pending.AptSources {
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
		host, fixes := hostLabel(in, hostID), fixesLabel(advisories)
		switch is.Variant {
		case store.AptRefresh:
			a.Title = fmt.Sprintf("Refresh the package lists on %s (apt update): %s, %s not installable", host, cmp.Or(is.Short, is.Reason), fixes)
		case store.AptAddSecurity:
			a.Title = fmt.Sprintf("Add the security repository %s on %s: %s not installable", is.Suite, host, fixes)
		default:
			a.Title = fmt.Sprintf("Fix the package sources on %s (%s): %s not installable", host, is.Reason, fixes)
		}
		out = append(out, a)
	}
	return out
}

func fixesLabel(n int) string {
	if n == 1 {
		return "1 published fix"
	}
	return fmt.Sprintf("%d published fixes", n)
}
