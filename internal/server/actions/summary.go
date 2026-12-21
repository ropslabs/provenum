package actions

import (
	"net/url"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Overview is what the summary (level 0) and "No fix yet" show of the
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
	// NoFix: advisories without a fix in the distribution ("No fix yet"), except
	// those of packages whose security support ended (SupportEnded).
	NoFix []NoFixItem
	// NoFixKEV counts the distinct advisories of NoFix in
	// CISA KEV.
	NoFixKEV int
	// SupportEnded: installed packages whose Debian security support
	// ended: no further fixes, whatever the advisories (decided
	// 2026-12-09). SupportEnding: support ends within SupportEndingWithin.
	SupportEnded  []SupportItem
	SupportEnding []SupportItem
	// Unconfirmed: findings Provenum cannot decide reliably; they create
	// no actions and are counted on the summary for review (ADR 0010).
	Unconfirmed Unconfirmed
	// Watched: where the open findings of each watchlist entry stand, in
	// list order (ADR 0015); WatchUnmatched counts the active hosts not
	// matched against advisory data, WatchUnmatchedContainers their running
	// containers not assessed: there they are unknown.
	Watched                  []WatchedItem `json:",omitempty"`
	WatchUnmatched           int           `json:",omitempty"`
	WatchUnmatchedContainers int           `json:",omitempty"`
	// Containers: the running containers with findings in CISA KEV or on
	// the watchlist that no image action fixes (containers.go).
	Containers []ContainerAlert `json:",omitempty"`
}

// WatchedItem is one watchlist entry with the hosts of its open findings,
// by where they stand: an action fixes them (an alert, P1 or P0), no fix
// in the distribution yet, a published fix not installable, or
// unconfirmed. A host with findings in several states counts in each;
// Hosts counts each once. The same for the running containers of active
// hosts: fixed in Debian (pull or rebuild the image: a container alert),
// no fix in Debian yet, or unconfirmed. Stopped containers make no alert
// and are only counted.
type WatchedItem struct {
	Entry          store.WatchEntry
	Hosts          int
	Action         int
	NoFix          int
	NotInstallable int
	Unconfirmed    int

	Containers           int `json:",omitempty"`
	ContainerFixed       int `json:",omitempty"`
	ContainerNoFix       int `json:",omitempty"`
	ContainerUnconfirmed int `json:",omitempty"`
	ContainersStopped    int `json:",omitempty"`

	// An image entry: the running containers of the image, and of them
	// the ones not assessed with why (their findings are unknown).
	ImageContainers  int      `json:",omitempty"`
	ImageNotAssessed int      `json:",omitempty"`
	NotAssessedWhy   []string `json:",omitempty"`

	// Of the hosts and running containers:
	Advisories int      // distinct open advisories
	KEV        int      // of them in CISA KEV
	Sources    []string // "php8.2 (Debian bookworm)", sorted
}

// WithoutAction reports whether the entry has open findings that no action
// or container alert fixes: an alert to look at although the queue has
// nothing to do for it.
func (w WatchedItem) WithoutAction() bool {
	return w.NoFix+w.NotInstallable+w.Unconfirmed+w.ContainerNoFix+w.ContainerUnconfirmed > 0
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
	// has to look up (KEVUnimportant, KEVNegligible), sorted.
	Links []string
}

// KEVUnimportant is why a finding in CISA KEV that Debian rates
// unimportant and has no fix for is unconfirmed instead of a known
// exploited vulnerability without a fix (ADR 0010, decided 2026-12-08):
// Debian assigns unimportant when its package is not the affected
// configuration (CVE-2026-123158 in OpenSSH: musl without PAM).
const KEVUnimportant = "KEV listed, Debian rates unimportant (likely not the affected configuration)"

// KEVNegligible is KEVUnimportant for Ubuntu, whose priority negligible
// stands where Debian's urgency unimportant does (ADR 0012).
const KEVNegligible = "KEV listed, Ubuntu rates negligible (likely not the affected configuration)"

// kevMinor is KEVUnimportant or KEVNegligible, by the finding's ecosystem.
func kevMinor(ecosystem string) string {
	if strings.HasPrefix(ecosystem, "Ubuntu:") {
		return KEVNegligible
	}
	return KEVUnimportant
}

// IsKEVMinor reports whether a reason is KEVUnimportant or KEVNegligible.
func IsKEVMinor(reason string) bool { return reason == KEVUnimportant || reason == KEVNegligible }

// unconfirmedReason is why a finding is unconfirmed: the matcher's
// reason, KEVUnimportant or KEVNegligible; "" if it is not.
func unconfirmedReason(f store.Finding, d Data) string {
	_, inKEV := d.KEV[f.Advisory]
	return UnconfirmedReason(f, inKEV)
}

// UnconfirmedReason is unconfirmedReason for a caller that knows whether
// the finding's advisory is in CISA KEV (the where search, so that it
// tells the same as the summary).
func UnconfirmedReason(f store.Finding, inKEV bool) string {
	if f.Unconfirmed != "" {
		return f.Unconfirmed
	}
	if inKEV && f.State == store.FindingAffected && unimportant(f.Urgency) {
		return kevMinor(f.Ecosystem)
	}
	return ""
}

// unimportant: Debian urgency unimportant ("*": the urgency is not final),
// or Ubuntu priority negligible, which means the same: a security problem
// with no meaningful impact on Ubuntu's package (ADR 0012).
func unimportant(urgency string) bool {
	u := strings.TrimRight(urgency, "*")
	return u == "unimportant" || u == "negligible"
}

// severityName names the distribution's own severity of a finding:
// "Debian urgency", "Ubuntu priority".
func severityName(ecosystem string) string {
	if strings.HasPrefix(ecosystem, "Ubuntu:") {
		return "Ubuntu priority"
	}
	return "Debian urgency"
}

// TrackerLink is the advisory's page in its distribution's security
// tracker, "" if Provenum knows none.
func TrackerLink(ecosystem, advisory string) string {
	switch {
	case strings.HasPrefix(ecosystem, "Debian:"):
		return "https://security-tracker.debian.org/tracker/" + url.PathEscape(advisory)
	case strings.HasPrefix(ecosystem, "Ubuntu:"):
		return "https://ubuntu.com/security/" + url.PathEscape(advisory)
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

// NoFixItem is one line of "No fix yet": the advisories without a fix of
// one source package, or for the running kernel one line per host and
// kernel (ADR 0010), since a kernel has hundreds.
type NoFixItem struct {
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

// Summarise computes the overview from in.Findings. The service computes
// the same from findings read one group at a time (part, merge).
func Summarise(in Input, causes Causes) Overview {
	return merge(in, partsOf(in, causes))
}

// partsOf computes the parts of in.Findings, one per group.
func partsOf(in Input, causes Causes) map[store.Group]*part {
	same := func(r string) string { return r }
	if causes.Fix == nil {
		causes.Fix = same
	}
	if causes.Unconfirmed == nil {
		causes.Unconfirmed = same
	}
	parts := map[store.Group]*part{}
	for _, f := range in.Findings {
		g := store.Group{Ecosystem: f.Ecosystem, Source: f.Source}
		p := parts[g]
		if p == nil {
			p = newPart()
			parts[g] = p
		}
		p.add(in, f, causes)
	}
	return parts
}

// urgencyNote says how the distribution rates a KEV advisory without a
// fix: the operator needs both assessments (explainable priority).
// unimportant and negligible ones are not on the KEV list (KEVUnimportant).
func urgencyNote(ecosystem, urgency string) string {
	switch urgency {
	case "", "not yet assigned":
		return ""
	}
	return " (" + severityName(ecosystem) + ": " + urgency + ")"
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
