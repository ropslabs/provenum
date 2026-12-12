package actions

import (
	"fmt"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Priorities (ARCHITECTURE §5.4, ADR 0010).
const (
	P0 = 0
	P1 = 1
	P2 = 2
	P3 = 3
)

// EPSSThreshold lifts a finding on an in-use component to P1.
const EPSSThreshold = 0.1

// Data is the exploitation data priorities are based on.
type Data struct {
	KEV  map[string]store.KEVEntry
	EPSS map[string]store.EPSSScore
	// EPSSDate is the score date of the EPSS data (YYYY-MM-DD).
	EPSSDate string
	// intern shares repeated strings during a recompute; nil: none.
	intern interner
}

// rated is a finding with its priority and the reasons for it.
type rated struct {
	f store.Finding
	p int
	// basis: KEV, EPSS, Debian urgency; use: what usage did to it.
	basis []string
	use   string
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
}

// KEVUnimportantBasis is the reason of a finding in CISA KEV that Debian
// rates unimportant: P1 instead of P0 (ADR 0010, decided 2026-12-08).
const KEVUnimportantBasis = "Debian urgency: unimportant, likely not the affected configuration (KEV: P1 instead of P0)"

// rate decides a finding's priority (ADR 0010, decided 2026-12-07):
//   - in CISA KEV: P0, whatever its use; P1 when Debian rates it
//     unimportant (decided 2026-12-08: KEV lists a vulnerability, Debian's
//     urgency says whether its package is the affected configuration);
//   - Debian urgency unimportant: P3 (watchlist only without a fix);
//   - EPSS ≥ 0.1 or Debian urgency high: P1;
//   - otherwise P2;
//   - not in use by a running process lowers a finding that is not in KEV
//     by one level (P1 → P2, P2 → P3), unless its packages hold privileged
//     programs (setuid, setgid, file capabilities), or either is unknown.
//     Not in use is not "not exploitable": an attacker or a cron job can
//     start the program after the scan (decided 2026-12-08).
func rate(f store.Finding, d Data) rated {
	r := rated{f: f, p: P2}
	urgency := strings.TrimRight(f.Urgency, "*")
	if k, ok := d.KEV[f.Advisory]; ok {
		r.p, r.inUse, r.kev, r.weight = P0, true, true, 2
		why := "in CISA KEV since " + k.DateAdded
		if k.Ransomware {
			why += ", known ransomware use"
			r.weight = 3
		}
		r.basis = append(r.basis, why)
		if urgency == "unimportant" {
			r.p = P1
			r.basis = append(r.basis, KEVUnimportantBasis)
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
	if urgency == "unimportant" {
		r.p = P3
		r.basis = append(r.basis, "Debian urgency: unimportant (capped at P3)")
		return r
	}
	if hasEPSS {
		r.weight = e.EPSS
		r.basis = append(r.basis, epssReason(e.EPSS, d.EPSSDate))
		if e.EPSS >= EPSSThreshold {
			r.p = P1
		}
	} else if strings.HasPrefix(f.Advisory, "CVE-") {
		r.basis = append(r.basis, "no EPSS score")
	}
	switch urgency {
	case "high":
		r.p = P1
		r.basis = append(r.basis, "Debian urgency: high")
	case "", "not yet assigned":
		r.basis = append(r.basis, "no severity from Debian (urgency not yet assigned)")
	default:
		r.basis = append(r.basis, "Debian urgency: "+urgency)
	}
	r.use, r.inUse = useReason(f.Usage)
	switch {
	case !r.inUse && r.p < P3:
		r.use = fmt.Sprintf("%s (P%d → P%d)", r.use, r.p, r.p+1)
		r.p++
		r.shown = r.use
	case f.Usage.InUse == store.UsageYes:
		r.shown = r.use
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

// list names up to three items and counts the rest.
func list(items []string) string {
	if len(items) <= 3 {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:3], ", "), len(items)-3)
}
