package actions

import (
	"fmt"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Priorities (ARCHITECTURE §5.4, ADR 0010).
const (
	P0 = 0
	P1 = 1
	P2 = 2
	P3 = 3
)

// DefaultEPSSMin is the EPSS score from which a finding on a package in
// use is an alert (P1): the top 1 % of scored CVEs on 2026-12-13 (ADR 0015).
const DefaultEPSSMin = 0.5

// Data is the exploitation data priorities are based on.
type Data struct {
	KEV  map[string]store.KEVEntry
	EPSS map[string]store.EPSSScore
	// EPSSDate is the score date of the EPSS data (YYYY-MM-DD).
	EPSSDate string
	// EPSSMin is the alert threshold (Policy.EPSSMin); 0: DefaultEPSSMin.
	EPSSMin float64
	// EPSSStale: the EPSS data is stale. Its scores are shown, but raise
	// nothing (ADR 0015: no alert from stale scores).
	EPSSStale bool
	// Watch is the operator's watchlist; nil: empty.
	Watch *Watchlist
	// intern shares repeated strings during a recompute; nil: none.
	intern interner
}

func (d Data) epssMin() float64 {
	if d.EPSSMin <= 0 {
		return DefaultEPSSMin
	}
	return d.EPSSMin
}

// Policy is what the operator configures of the alert classes (ADR 0015).
type Policy struct {
	// EPSSMin: a score at or above it on a package in use, privileged or
	// of unknown use is P1 (alerts.epss_min); 1 turns the class off;
	// 0: DefaultEPSSMin.
	EPSSMin float64
	// StaleAfter is the staleness limit per feed (kev, epss).
	StaleAfter map[string]time.Duration
}

// rated is a finding with its priority and the reasons for it.
type rated struct {
	f store.Finding
	p int
	// basis: KEV, EPSS, Debian urgency; use: what usage did to it.
	basis []string
	use   string
	// brief replaces basis in the action's reasons when the watchlist
	// decides the priority: "on the watchlist: package php8.2" for all its
	// advisories, whatever their EPSS scores (Explain keeps basis).
	brief []string
	// shown is use when it decides the priority (level 2): "used by …",
	// or "not in use …" when that lowered it. "… not lowered" and "KEV:
	// stays P0" are evidence only (level 3, Explain).
	shown string
	// inUse: used, privileged or unknown: it is not lowered.
	inUse bool
	// kev: the advisory is in CISA KEV (known exploited).
	kev bool
	// weight orders reasons of the same priority, strongest first: KEV
	// (with known ransomware use above), then the EPSS score.
	weight float64
	// watched: the watchlist matches it (containers only).
	watched bool
}

// KEVUnimportantBasis is the reason of a finding in CISA KEV that Debian
// rates unimportant: P1 instead of P0 (ADR 0010, decided 2026-12-08).
const KEVUnimportantBasis = "Debian urgency: unimportant, likely not the affected configuration (KEV: P1 instead of P0)"

// KEVNegligibleBasis is KEVUnimportantBasis for Ubuntu's priority
// negligible (ADR 0012).
const KEVNegligibleBasis = "Ubuntu priority: negligible, likely not the affected configuration (KEV: P1 instead of P0)"

// rate decides a finding's priority (ADR 0010, decided 2026-12-07; the
// alert classes of ADR 0015, decided 2026-12-13):
//   - in CISA KEV: P0, whatever its use; P1 when Debian rates it
//     unimportant (decided 2026-12-08: KEV lists a vulnerability, Debian's
//     urgency says whether its package is the affected configuration);
//   - Debian urgency unimportant: P3 (no fix: "No fix yet" only);
//   - EPSS at or above the threshold (Data.EPSSMin) on a package in use,
//     holding a privileged program, or of unknown use: P1. A probability
//     together with "not in use" is routine. Stale EPSS data raises
//     nothing;
//   - otherwise P2. Debian urgency high is a reason, it no longer raises a
//     finding on its own (ADR 0015);
//   - on the operator's watchlist (its CVE, source or binary package):
//     at least P1, never lowered by use (ADR 0015);
//   - not in use by a running process lowers P2 to P3, unless its packages
//     hold privileged programs (setuid, setgid, file capabilities), or
//     either is unknown. Not in use is not "not exploitable": an attacker
//     or a cron job can start the program after the scan (decided
//     2026-12-08).
//
// P0 and P1 are alerts; P2 and P3 order the routine updates (ADR 0015).
func rate(f store.Finding, d Data) rated {
	r := rate1(f, d)
	watched := d.Watch.Match(f)
	if len(watched) == 0 {
		return r
	}
	why := watchReason(watched)
	r.basis = append(r.basis, why)
	r.weight = max(r.weight, watchWeight)
	if r.p <= P1 {
		return r // KEV, or EPSS on a package in use: already an alert
	}
	r.p, r.inUse, r.brief = P1, true, []string{why}
	switch {
	case f.Usage.InUse == store.UsageYes:
		r.use = "used by " + list(f.Usage.By)
		r.shown = r.use
	case f.Usage.InUse == store.UsageNo && f.Usage.Privileged == store.UsageNo:
		r.use, r.shown = "not in use by a running process (watched: stays P1)", ""
	default:
		r.use, _ = useReason(f.Usage)
		r.shown = useFact(f.Usage)
	}
	return r
}

// watchWeight orders a watched finding's reason between KEV (2, 3) and
// EPSS scores (at most 1).
const watchWeight = 1.5

// rate1 is rate without the watchlist.
func rate1(f store.Finding, d Data) rated {
	r := rated{f: f, p: P2}
	urgency := strings.TrimRight(f.Urgency, "*")
	ubuntu := strings.HasPrefix(f.Ecosystem, "Ubuntu:")
	if k, ok := d.KEV[f.Advisory]; ok {
		r.p, r.inUse, r.kev, r.weight = P0, true, true, 2
		why := "in CISA KEV since " + k.DateAdded
		if k.Ransomware {
			why += ", known ransomware use"
			r.weight = 3
		}
		r.basis = append(r.basis, why)
		if unimportant(urgency) {
			r.p = P1
			if ubuntu {
				r.basis = append(r.basis, KEVNegligibleBasis)
			} else {
				r.basis = append(r.basis, KEVUnimportantBasis)
			}
		}
		// Use never lowers a KEV finding (decided 2026-12-07).
		stays := fmt.Sprintf(" (KEV: stays P%d)", r.p)
		switch {
		case f.Usage.InUse == store.UsageNo && f.Usage.Privileged == store.UsageYes:
			r.use = "privileged program " + list(f.Usage.Files) + " (setuid, setgid or capabilities), not running" + stays
		case f.Usage.InUse == store.UsageNo:
			r.use = "not in use by a running process" + stays
		}
		return r
	}
	e, hasEPSS := d.EPSS[f.Advisory]
	if unimportant(urgency) {
		r.p = P3
		r.basis = append(r.basis, severityName(f.Ecosystem)+": "+urgency+" (capped at P3)")
		return r
	}
	r.use, r.inUse = useReason(f.Usage)
	if hasEPSS {
		r.weight = e.EPSS
		why := epssReason(e.EPSS, d.EPSSDate)
		above := d.epssMin() < 1 && e.EPSS >= d.epssMin()
		switch {
		case above && d.EPSSStale:
			why += ", stale data: not used for the priority"
		case above && r.inUse:
			r.p = P1
			why += fmt.Sprintf(", alert threshold %.2f", d.epssMin())
		}
		r.basis = append(r.basis, why)
	} else if strings.HasPrefix(f.Advisory, "CVE-") {
		r.basis = append(r.basis, "no EPSS score")
	}
	switch {
	case ubuntu && urgency == "":
		r.basis = append(r.basis, "no severity from Ubuntu (no priority assigned)")
	case urgency == "", urgency == "not yet assigned":
		r.basis = append(r.basis, "no severity from Debian (urgency not yet assigned)")
	default:
		r.basis = append(r.basis, severityName(f.Ecosystem)+": "+urgency)
	}
	switch {
	case !r.inUse && r.p < P3:
		r.use = fmt.Sprintf("%s (P%d → P%d)", r.use, r.p, r.p+1)
		r.p++
		r.shown = r.use
	case f.Usage.InUse == store.UsageYes:
		r.shown = r.use
	case r.p == P1:
		// Raised because privileged or of unknown use: say so at level 2.
		r.shown = useFact(f.Usage)
	}
	return r
}

// Explain gives a finding's own priority and its reasons, with the same
// rules as the actions (evidence, level 3).
func Explain(f store.Finding, d Data) (int, []string) {
	r := rate(f, d)
	reasons := append([]string(nil), r.basis...)
	if r.use != "" {
		reasons = append(reasons, r.use)
	}
	return r.p, reasons
}

func epssReason(score float64, date string) string {
	s := fmt.Sprintf("EPSS %.2f", score)
	if score < 0.01 {
		s = "EPSS < 0.01"
	}
	if date != "" {
		s += " (" + date + ")"
	}
	return s
}

// useReason explains a finding's use; inUse is false only when it is
// known to be neither in use nor privileged.
func useReason(u store.Usage) (string, bool) {
	switch {
	case u.InUse == store.UsageYes:
		return "used by " + list(u.By), true
	case u.Privileged == store.UsageYes:
		return "privileged program " + list(u.Files) + " (setuid, setgid or capabilities): not lowered", true
	case u.InUse == store.UsageNo && u.Privileged == store.UsageNo:
		return "not in use by a running process", false
	case len(u.Unknown) > 0:
		return strings.Join(u.Unknown, "; ") + ": not lowered", true
	}
	return "use unknown: not lowered", true
}

// useFact says, without the consequence, why a finding counts as in use:
// a privileged program, or use unknown.
func useFact(u store.Usage) string {
	switch {
	case u.Privileged == store.UsageYes:
		return "privileged program " + list(u.Files) + " (setuid, setgid or capabilities)"
	case len(u.Unknown) > 0:
		return strings.Join(u.Unknown, "; ")
	}
	return "use unknown"
}

// list names up to three items and counts the rest.
func list(items []string) string {
	if len(items) <= 3 {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:3], ", "), len(items)-3)
}
