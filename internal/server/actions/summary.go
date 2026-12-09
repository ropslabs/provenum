package actions

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Overview is what the summary (level 0) and the watchlist show of the
// open findings besides the actions (ARCHITECTURE §6, ADR 0010). Findings
// of archived hosts are not in Input; unconfirmed findings are only in
// Unconfirmed.
type Overview struct {
	// KEV are the known exploited vulnerabilities no action fixes: no fix
	// in the distribution, or a published fix that is not installable for
	// a reason no apt-sources action covers. "No fix" is not "no urgency".
	KEV []KEVOpen
	// NotInstallable counts the published fixes that are not installable
	// on hosts without a host-wide cause (no apt-sources action covers
	// them), by cause (decided 2026-12-08).
	NotInstallable NotInstallable
	// Watchlist: advisories without a fix in the distribution, except
	// those of packages whose security support ended (SupportEnded).
	Watchlist []WatchItem
	// SupportEnded: installed packages whose Debian security support
	// ended: no further fixes, whatever the advisories (decided
	// 2026-12-09). SupportEnding: support ends within SupportEndingWithin.
	SupportEnded  []SupportItem
	SupportEnding []SupportItem
	// Unconfirmed: findings Provenum cannot decide reliably; they create
	// no actions and are counted on the summary for review (ADR 0010).
	Unconfirmed Unconfirmed
}

// Unconfirmed counts the unconfirmed findings and groups them for review.
type Unconfirmed struct {
	Findings int
	Hosts    int
	KEV      int          // distinct advisories in CISA KEV
	Causes   []CauseCount // most findings first
	Items    []UnconfirmedItem
}

// UnconfirmedItem is one group of unconfirmed findings: one source package
// and cause, or for the running kernel one host, kernel and cause.
type UnconfirmedItem struct {
	Ecosystem  string
	Source     string
	Cause      string
	Kernel     bool
	Host       string   // kernel items only
	Hosts      []string // names, sorted
	Advisories []string // sorted
	KEV        int      // of them in CISA KEV
	// Reasons are the findings' own reasons, distinct and sorted.
	Reasons []string
	// Links point to the distribution's tracker for advisories a reviewer
	// has to look up (KEVUnimportant), sorted.
	Links []string
}

// KEVUnimportant is why a finding in CISA KEV that Debian rates
// unimportant and has no fix for is unconfirmed instead of a known
// exploited vulnerability without a fix (ADR 0010, decided 2026-12-08):
// Debian assigns unimportant when its package is not the affected
// configuration (CVE-2026-123158 in OpenSSH: musl without PAM).
const KEVUnimportant = "KEV listed, Debian rates unimportant (likely not the affected configuration)"

// unconfirmedReason is why a finding is unconfirmed: the matcher's
// reason, or KEVUnimportant; "" if it is not.
func unconfirmedReason(f store.Finding, d Data) string {
	if f.Unconfirmed != "" {
		return f.Unconfirmed
	}
	if _, inKEV := d.KEV[f.Advisory]; inKEV && f.State == store.FindingAffected && unimportant(f.Urgency) {
		return KEVUnimportant
	}
	return ""
}

// unimportant: Debian urgency unimportant ("*": the urgency is not final).
func unimportant(urgency string) bool {
	return strings.TrimRight(urgency, "*") == "unimportant"
}

// TrackerLink is the advisory's page in its distribution's security
// tracker, "" if Provenum knows none.
func TrackerLink(ecosystem, advisory string) string {
	if strings.HasPrefix(ecosystem, "Debian:") {
		return "https://security-tracker.debian.org/tracker/" + url.PathEscape(advisory)
	}
	return ""
}

// Causes sort the reasons of findings into causes (match.FixCause,
// match.UnconfirmedCause).
type Causes struct {
	Fix         func(reason string) string
	Unconfirmed func(reason string) string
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

// Summarise computes the overview.
func Summarise(in Input, causes Causes) Overview {
	var o Overview
	o.Unconfirmed = unconfirmed(in, causes.Unconfirmed)
	o.SupportEnded, o.SupportEnding = supportItems(in)
	cause := causes.Fix
	kev := map[string]*KEVOpen{}
	type causeAcc struct {
		findings int
		hosts    map[string]bool
	}
	byCause := map[string]*causeAcc{}
	niHosts := map[string]bool{}
	watch := map[string]*WatchItem{}
	advSeen := map[string]map[string]bool{} // watch key -> advisories
	hostSeen := map[string]map[string]bool{}
	for _, f := range in.Findings {
		if unconfirmedReason(f, in.Data) != "" || !store.FindingOpen(f.State) || f.Scope != 0 {
			continue
		}
		if _, ok := in.Hosts[f.HostID]; !ok {
			continue
		}
		host := hostLabel(in, f.HostID)
		covered := len(in.States[f.HostID].Pending.AptSources) > 0 // an apt-sources action
		ended := supportEnded(in, f)
		var why string
		switch {
		case f.State == store.FindingAffected && ended:
			why = "no fix in " + distribution(f.Ecosystem) + ": its security support for " + f.Source + " ended"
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
			acc := byCause[c]
			if acc == nil {
				acc = &causeAcc{hosts: map[string]bool{}}
				byCause[c] = acc
			}
			acc.findings++
			acc.hosts[f.HostID] = true
			niHosts[f.HostID] = true
			o.NotInstallable.Findings++
		}
		k, inKEV := in.Data.KEV[f.Advisory]
		// Debian rates it unimportant: not an alarm, with a fix or without
		// one (ADR 0010, decided 2026-12-08); a published fix is a P1
		// apt-sources action or counted as not installable.
		if inKEV && why != "" && !unimportant(f.Urgency) {
			e := kev[f.Advisory]
			if e == nil {
				e = &KEVOpen{Entry: k}
				kev[f.Advisory] = e
			}
			e.Hosts = appendUnique(e.Hosts, host)
			e.Sources = appendUnique(e.Sources, f.Source+" ("+ecosystemLabel(f.Ecosystem)+")")
			e.Why = appendUnique(e.Why, why)
		}
		if f.State != store.FindingAffected || ended {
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
			if unimportant(f.Urgency) {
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
	for c, acc := range byCause {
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

// unconfirmed groups the open unconfirmed findings of active hosts.
func unconfirmed(in Input, cause func(string) string) Unconfirmed {
	var u Unconfirmed
	type acc struct {
		item        *UnconfirmedItem
		advs, hosts map[string]bool
		reasons     map[string]bool
		links       map[string]bool
	}
	groups := map[string]*acc{}
	hosts, kev := map[string]bool{}, map[string]bool{}
	type causeAcc struct {
		findings int
		hosts    map[string]bool
	}
	byCause := map[string]*causeAcc{}
	for _, f := range in.Findings {
		reason := unconfirmedReason(f, in.Data)
		if reason == "" || !store.FindingOpen(f.State) || f.Scope != 0 {
			continue
		}
		if _, ok := in.Hosts[f.HostID]; !ok {
			continue
		}
		u.Findings++
		hosts[f.HostID] = true
		_, inKEV := in.Data.KEV[f.Advisory]
		if inKEV {
			kev[f.Advisory] = true
		}
		c := KEVUnimportant
		if reason != KEVUnimportant {
			c = cause(reason)
		}
		ca := byCause[c]
		if ca == nil {
			ca = &causeAcc{hosts: map[string]bool{}}
			byCause[c] = ca
		}
		ca.findings++
		ca.hosts[f.HostID] = true

		key := f.Ecosystem + "\x00" + f.Source + "\x00" + c
		kernel := slices.Contains(f.Usage.By, store.UsageRunningKernel)
		if kernel {
			key += "\x00" + f.HostID
		}
		g := groups[key]
		if g == nil {
			g = &acc{item: &UnconfirmedItem{Ecosystem: f.Ecosystem, Source: f.Source, Cause: c, Kernel: kernel},
				advs: map[string]bool{}, hosts: map[string]bool{}, reasons: map[string]bool{}, links: map[string]bool{}}
			if kernel {
				g.item.Host = hostLabel(in, f.HostID)
			}
			groups[key] = g
		}
		if !g.hosts[f.HostID] {
			g.hosts[f.HostID] = true
			g.item.Hosts = append(g.item.Hosts, hostLabel(in, f.HostID))
		}
		if !g.advs[f.Advisory] {
			g.advs[f.Advisory] = true
			g.item.Advisories = append(g.item.Advisories, f.Advisory)
			if inKEV {
				g.item.KEV++
			}
		}
		if !g.reasons[reason] {
			g.reasons[reason] = true
			g.item.Reasons = append(g.item.Reasons, reason)
		}
		if l := TrackerLink(f.Ecosystem, f.Advisory); reason == KEVUnimportant && l != "" && !g.links[l] {
			g.links[l] = true
			g.item.Links = append(g.item.Links, l)
		}
	}
	u.Hosts, u.KEV = len(hosts), len(kev)
	for c, ca := range byCause {
		u.Causes = append(u.Causes, CauseCount{Cause: c, Findings: ca.findings, Hosts: len(ca.hosts)})
	}
	slices.SortFunc(u.Causes, func(a, b CauseCount) int {
		return cmp.Or(cmp.Compare(b.Findings, a.Findings), strings.Compare(a.Cause, b.Cause))
	})
	for _, g := range groups {
		slices.Sort(g.item.Hosts)
		slices.Sort(g.item.Advisories)
		slices.Sort(g.item.Reasons)
		slices.Sort(g.item.Links)
		u.Items = append(u.Items, *g.item)
	}
	slices.SortFunc(u.Items, func(a, b UnconfirmedItem) int {
		return cmp.Or(cmp.Compare(b.KEV, a.KEV), cmp.Compare(len(b.Advisories), len(a.Advisories)),
			strings.Compare(a.Source, b.Source), strings.Compare(a.Ecosystem, b.Ecosystem),
			strings.Compare(a.Cause, b.Cause), strings.Compare(a.Host, b.Host))
	})
	return u
}

// urgencyNote says how Debian rates a KEV advisory without a fix: the
// operator needs both assessments (explainable priority). unimportant ones
// are not on the KEV list (KEVUnimportant).
func urgencyNote(urgency string) string {
	switch urgency {
	case "", "not yet assigned":
		return ""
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
