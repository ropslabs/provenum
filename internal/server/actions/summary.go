package actions

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Overview is what the summary (level 0) and the watchlist show of the
// open findings besides the actions (ARCHITECTURE §6, ADR 0010). Findings
// of archived hosts are not in Input; unconfirmed findings are left out
// (they are counted on their own).
type Overview struct {
	// KEV are the known exploited vulnerabilities no action fixes: no fix
	// in the distribution, or a published fix that is not installable for
	// a reason no apt-sources action covers. "No fix" is not "no urgency".
	KEV []KEVOpen
	// NotInstallable counts the published fixes that are not installable
	// on hosts without a host-wide cause (no apt-sources action covers
	// them), by cause (decided 2026-12-08).
	NotInstallable NotInstallable
	// Watchlist: advisories without a fix in the distribution.
	Watchlist []WatchItem
}

// KEVOpen is one known exploited vulnerability without an action.
type KEVOpen struct {
	Entry   store.KEVEntry
	Hosts   []string // names, sorted
	Sources []string // e.g. "openssl (Debian bookworm)", sorted
	// Why no action fixes it, e.g. "no fix in Debian yet".
	Why []string
}

// NotInstallable counts published fixes that are not installable.
type NotInstallable struct {
	Findings int
	Hosts    int
	Causes   []CauseCount // most findings first
}

// CauseCount is one cause of NotInstallable.
type CauseCount struct {
	Cause    string
	Findings int
	Hosts    int
}

// WatchItem is one line of the watchlist: the advisories without a fix of
// one source package, or for the running kernel one line per host and
// kernel (ADR 0010), since a kernel has hundreds.
type WatchItem struct {
	Ecosystem string
	Source    string
	// Kernel lines: the host and the installed kernel source version.
	Kernel    bool
	Host      string
	Installed string
	Hosts     []string // names, sorted
	// Advisories are the advisory IDs, sorted.
	Advisories []string
	KEV        int // of them in CISA KEV
	// Unimportant: Debian urgency unimportant, which never makes an action
	// without a fix (ADR 0010).
	Unimportant int
}

// Summarise computes the overview. cause sorts the reason of a published
// fix that is not installable into a cause (match.FixCause).
func Summarise(in Input, cause func(reason string) string) Overview {
	var o Overview
	kev := map[string]*KEVOpen{}
	type causeAcc struct {
		findings int
		hosts    map[string]bool
	}
	causes := map[string]*causeAcc{}
	niHosts := map[string]bool{}
	watch := map[string]*WatchItem{}
	advSeen := map[string]map[string]bool{} // watch key -> advisories
	hostSeen := map[string]map[string]bool{}
	for _, f := range in.Findings {
		if f.Unconfirmed != "" || !store.FindingOpen(f.State) || f.Scope != 0 {
			continue
		}
		if _, ok := in.Hosts[f.HostID]; !ok {
			continue
		}
		host := hostLabel(in, f.HostID)
		covered := len(in.States[f.HostID].Pending.AptSources) > 0 // an apt-sources action
		var why string
		switch {
		case f.State == store.FindingAffected:
			why = "no fix in " + distribution(f.Ecosystem) + " yet" + urgencyNote(f.Urgency)
		case f.State == store.FindingFixPublished && !covered:
			why = "fix not installable"
			if len(f.Reasons) > 0 {
				why += ": " + f.Reasons[0]
			}
			c := cause("")
			if len(f.Reasons) > 0 {
				c = cause(f.Reasons[0])
			}
			acc := causes[c]
			if acc == nil {
				acc = &causeAcc{hosts: map[string]bool{}}
				causes[c] = acc
			}
			acc.findings++
			acc.hosts[f.HostID] = true
			niHosts[f.HostID] = true
			o.NotInstallable.Findings++
		}
		k, inKEV := in.Data.KEV[f.Advisory]
		if inKEV && why != "" {
			e := kev[f.Advisory]
			if e == nil {
				e = &KEVOpen{Entry: k}
				kev[f.Advisory] = e
			}
			e.Hosts = appendUnique(e.Hosts, host)
			e.Sources = appendUnique(e.Sources, f.Source+" ("+ecosystemLabel(f.Ecosystem)+")")
			e.Why = appendUnique(e.Why, why)
		}
		if f.State != store.FindingAffected {
			continue
		}
		key := f.Ecosystem + "\x00" + f.Source
		kernel := slices.Contains(f.Usage.By, store.UsageRunningKernel)
		if kernel {
			key += "\x00" + f.HostID
		}
		w := watch[key]
		if w == nil {
			w = &WatchItem{Ecosystem: f.Ecosystem, Source: f.Source, Kernel: kernel}
			if kernel {
				w.Host, w.Installed = host, f.Installed
			}
			watch[key] = w
			advSeen[key], hostSeen[key] = map[string]bool{}, map[string]bool{}
		}
		if !hostSeen[key][f.HostID] {
			hostSeen[key][f.HostID] = true
			w.Hosts = append(w.Hosts, host)
		}
		if !advSeen[key][f.Advisory] {
			advSeen[key][f.Advisory] = true
			w.Advisories = append(w.Advisories, f.Advisory)
			if inKEV {
				w.KEV++
			}
			if f.Urgency == "unimportant" {
				w.Unimportant++
			}
		}
	}

	for _, e := range kev {
		slices.Sort(e.Hosts)
		slices.Sort(e.Sources)
		slices.Sort(e.Why)
		o.KEV = append(o.KEV, *e)
	}
	// Most hosts first; known ransomware use first among equals.
	slices.SortFunc(o.KEV, func(a, b KEVOpen) int {
		return cmp.Or(cmp.Compare(len(b.Hosts), len(a.Hosts)), boolFirst(a.Entry.Ransomware, b.Entry.Ransomware),
			strings.Compare(a.Entry.CVE, b.Entry.CVE))
	})

	o.NotInstallable.Hosts = len(niHosts)
	for c, acc := range causes {
		o.NotInstallable.Causes = append(o.NotInstallable.Causes, CauseCount{Cause: c, Findings: acc.findings, Hosts: len(acc.hosts)})
	}
	slices.SortFunc(o.NotInstallable.Causes, func(a, b CauseCount) int {
		return cmp.Or(cmp.Compare(b.Findings, a.Findings), strings.Compare(a.Cause, b.Cause))
	})

	for _, w := range watch {
		slices.Sort(w.Hosts)
		slices.Sort(w.Advisories)
		o.Watchlist = append(o.Watchlist, *w)
	}
	// KEV first, then the most advisories that matter (not unimportant).
	slices.SortFunc(o.Watchlist, func(a, b WatchItem) int {
		return cmp.Or(cmp.Compare(b.KEV, a.KEV),
			cmp.Compare(len(b.Advisories)-b.Unimportant, len(a.Advisories)-a.Unimportant),
			cmp.Compare(len(b.Hosts), len(a.Hosts)),
			strings.Compare(a.Source, b.Source), strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Host, b.Host))
	})
	return o
}

// urgencyNote says how Debian rates an advisory without a fix: CISA and
// Debian may disagree, and the operator needs both (explainable priority).
func urgencyNote(urgency string) string {
	switch urgency {
	case "", "not yet assigned":
		return ""
	case "unimportant":
		return " (Debian urgency: unimportant, Debian rates it minor or not reachable in the package)"
	}
	return " (Debian urgency: " + urgency + ")"
}

// distribution names an ecosystem's distribution: "Debian:bookworm" → "Debian".
func distribution(ecosystem string) string {
	d, _, _ := strings.Cut(ecosystem, ":")
	return d
}

func appendUnique(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// boolFirst orders true before false.
func boolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}
