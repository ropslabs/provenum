package where

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// fixSum counts the open advisories of one source on one host.
type fixSum struct {
	ecosystem, source                               string
	advisories                                      map[string]bool
	kev                                             int
	installable, notInstallable, noFix, unconfirmed int
	restart                                         int
	services, reboot                                bool    // what the restarts are
	published                                       []int64 // the findings whose fix is not installable
}

// fixSummaries sums the open findings by host, scope (0: the host, else a
// container) and advisory source (scopeKey).
func fixSummaries(open []store.FindingBrief, kev map[string]bool) map[string]*fixSum {
	out := map[string]*fixSum{}
	for _, f := range open {
		if !store.FindingOpen(f.State) {
			continue
		}
		key := scopeKey(f.HostID, f.Scope, f.Source)
		s := out[key]
		if s == nil {
			s = &fixSum{ecosystem: f.Ecosystem, source: f.Source, advisories: map[string]bool{}}
			out[key] = s
		}
		if s.advisories[f.Advisory] {
			continue
		}
		s.advisories[f.Advisory] = true
		if kev[f.Advisory] {
			s.kev++
		}
		switch {
		case f.Unconfirmed != "":
			s.unconfirmed++
		case f.Restart || f.Reboot:
			s.restart++
			s.services = s.services || f.Restart
			s.reboot = s.reboot || f.Reboot
		case f.State == store.FindingFixAvailable:
			s.installable++
		case f.State == store.FindingFixPublished:
			s.notInstallable++
			s.published = append(s.published, f.ID)
		default:
			s.noFix++
		}
	}
	return out
}

// scopeKey identifies a source package on a host (scope 0) or in one of
// its containers.
func scopeKey(hostID string, scope int64, source string) string {
	return fmt.Sprintf("%s\x00%d\x00%s", hostID, scope, source)
}

// containerFix says where a container package's source stands in the
// data of its distribution d: "2 open advisories: fixed in Debian for 1
// (pull or rebuild the image), no fix yet for 1".
func containerFix(d match.Distro, why string, sum *fixSum) string {
	switch {
	case why != "":
		return "not assessed: " + lowerFirst(why)
	case sum == nil:
		return "no open advisory"
	}
	n := len(sum.advisories)
	head := fmt.Sprintf("%d open %s", n, plural(n, "advisory", "advisories"))
	if sum.kev > 0 {
		head += fmt.Sprintf(" (%d in CISA KEV)", sum.kev)
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{{sum.notInstallable + sum.installable, "fixed in " + d.Name() + " for %d (pull or rebuild the image)"}, {sum.noFix, "no fix yet for %d"},
		{sum.unconfirmed, "unconfirmed: %d"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf(p.what, p.n))
		}
	}
	return head + ": " + strings.Join(parts, ", ")
}

// kevOf says which advisories of the findings are in CISA KEV.
func (s *search) kevOf(ctx context.Context, fs []store.FindingBrief) (map[string]bool, error) {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.Advisory)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	entries, err := s.st.KEV(ctx, ids)
	if err != nil {
		return nil, err
	}
	for id := range entries {
		out[id] = true
	}
	return out, nil
}

// hostFix says where a host package's source stands: "2 open advisories
// (1 in CISA KEV): fix installable for 2".
func hostFix(h *host, sum *fixSum) string {
	switch {
	case h.state == nil:
		return "not assessed yet"
	case h.state.Status != store.MatchMatched:
		if len(h.state.Gaps) > 0 {
			return "not assessed: " + lowerFirst(h.state.Gaps[0].Short)
		}
		return "not assessed"
	case sum == nil:
		return "no open advisory"
	}
	n := len(sum.advisories)
	head := fmt.Sprintf("%d open %s", n, plural(n, "advisory", "advisories"))
	if sum.kev > 0 {
		head += fmt.Sprintf(" (%d in CISA KEV)", sum.kev)
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{{sum.installable, fixInstallableFor}, {sum.notInstallable, fixNotInstallFor},
		{sum.noFix, "no fix yet for %d"}, {sum.restart, restartNeededFor}, {sum.unconfirmed, "unconfirmed: %d"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf(p.what, p.n))
		}
	}
	return head + ": " + strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func lowerFirst(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError || len(s) > size && unicode.IsUpper(rune(s[size])) {
		return s // an acronym or a name ("OS", "APT")
	}
	return string(unicode.ToLower(r)) + s[size:]
}

// findingState is a CVE's state on a host from its open finding.
func findingState(f store.Finding) (state, detail string) {
	switch {
	case f.Unconfirmed != "":
		return StateUnconfirmed, f.Unconfirmed
	case f.Reboot:
		return StateRebootNeeded, "fixed kernel installed (" + f.FixedVersion + " or newer), not running yet"
	case len(f.Restart) > 0:
		return StateRestartNeeded, "fix installed; still running the old code: " + listNames(f.Restart, 5)
	case f.State == store.FindingFixAvailable:
		d := "installed " + f.Installed + ", fixed in " + f.FixedVersion
		if c := candidate(f); c != "" {
			d += "; apt offers " + c
		}
		return StateFixInstallable, d
	case f.State == store.FindingFixPublished && f.Scope != 0:
		d := match.DistroOfEcosystem(f.Ecosystem)
		state := StateFixImage
		if d.Ubuntu() {
			state = StateFixImageUbuntu
		}
		return state, "installed " + f.Installed + ", fixed in " + f.FixedVersion + "; " + match.ContainerFixReason(d)
	case f.State == store.FindingFixPublished:
		d := "fixed in " + f.FixedVersion
		if len(f.Reasons) > 0 {
			d += "; " + strings.Join(f.Reasons, "; ")
		}
		return StateFixNotInstallable, d
	}
	d := match.DistroOfEcosystem(f.Ecosystem).Name() + " has no fix yet"
	if len(f.Reasons) > 0 && match.ProOnly(f.Reasons[0]) {
		// A container: only Ubuntu Pro has the fix (match.reasonProImage).
		return StateNoFix, "installed " + f.Installed + ", fixed in " + f.FixedVersion + "; " + f.Reasons[0]
	}
	switch {
	case f.NoDSAReason != "":
		d += " (" + f.NoDSAReason + ")"
	case f.NoDSA != "":
		d += " (no DSA: " + f.NoDSA + ")"
	}
	return StateNoFix, d
}

func candidate(f store.Finding) string {
	for _, b := range f.Binaries {
		if b.Candidate != "" {
			return b.Candidate
		}
	}
	return ""
}

// useOfFinding is the use the matcher recorded with an open finding.
func useOfFinding(m *Match, u store.Usage) {
	switch u.InUse {
	case store.UsageYes:
		m.InUse, m.UsedBy = UseYes, u.By
	case store.UsageNo:
		m.InUse, m.UseNote = UseNo, noteNotInUse
	default:
		m.InUse = UseUnknown
		if len(u.Unknown) > 0 {
			m.UseNote = u.Unknown[0]
		}
	}
}

// installedSources groups a host's or container's installed packages by
// the source the advisories name.
func installedSources(cs []store.HostComponent) map[string][]store.HostComponent {
	out := map[string][]store.HostComponent{}
	for _, c := range cs {
		if match.InstalledState(c.Status) {
			src := match.AdvisorySource(c.SourceName)
			out[src] = append(out[src], c)
		}
	}
	return out
}
