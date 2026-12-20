package match

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Ubuntu hosts are matched with Canonical's OSV data (feed ubuntu-osv,
// ADR 0009, ADR 0012). Its rows are brought into the form of the tracker's
// rows, so that every host takes the same path through the assessment, the
// origin decision and the lifecycle:
//
//   - a source has one row per advisory, merged from the standard archive
//     and Ubuntu Pro: the standard archive's fix if it has one, otherwise
//     Ubuntu Pro's, marked ProOnly;
//   - a row with a fix is "resolved" with it, one without is "open":
//     Canonical's data does not tell needed, deferred, pending or ignored
//     apart;
//   - Ubuntu's priority stands where the tracker has its urgency;
//   - not affected sources are absent from the data, as are advisories
//     Canonical does not track: no row, no finding, as on Debian.
//
// The kernel's sources are not among the rows (option B, ADR 0009
// amendment): they are matched in M3b PR 3. Until then the kernel of an
// Ubuntu host is a gap, never "up to date".

// UbuntuRows brings ubuntu-osv rows into the tracker's form, one row per
// release, source and advisory, sorted so.
func UbuntuRows(rows []store.UbuntuAdvisory) []store.DebianAdvisory {
	type pair struct{ std, pro *store.UbuntuAdvisory }
	by := map[string]*pair{}
	var keys []string
	for i := range rows {
		r := &rows[i]
		k := r.Release + "\x00" + r.Source + "\x00" + r.Advisory
		p := by[k]
		if p == nil {
			p = &pair{}
			by[k] = p
			keys = append(keys, k)
		}
		if r.Pro {
			p.pro = r
		} else {
			p.std = r
		}
	}
	slices.Sort(keys)
	out := make([]store.DebianAdvisory, 0, len(keys))
	for _, k := range keys {
		p := by[k]
		first := p.std
		if first == nil {
			first = p.pro
		}
		a := store.DebianAdvisory{Release: first.Release, Source: first.Source, Advisory: first.Advisory, Status: "open",
			Urgency: first.Priority}
		if a.Urgency == "" && p.pro != nil {
			a.Urgency = p.pro.Priority
		}
		switch {
		case p.std != nil && p.std.FixedVersion != "":
			a.Status, a.FixedVersion = "resolved", p.std.FixedVersion
		case p.pro != nil && p.pro.FixedVersion != "":
			a.Status, a.FixedVersion, a.ProOnly = "resolved", p.pro.FixedVersion, true
		}
		out = append(out, a)
	}
	return out
}

// ESM is whether Ubuntu Pro's ESM archives are enabled on a host: their
// lists (UbuntuESM, UbuntuESMApps), or their suites in the configured
// sources (<codename>-infra-security, <codename>-apps-security; checked
// 2026-12-19 against esm.ubuntu.com's InRelease files).
type ESM struct {
	// Active names the ESM archives found: esm-infra, esm-apps; nil when
	// none is.
	Active []string
	// Waiting: an open finding's fix is only in Ubuntu Pro and not
	// installable (set after the evaluation).
	Waiting bool
}

// esmArchives are the ESM archives by the suffix of their suites.
var esmArchives = []struct{ suffix, name string }{{"-infra-security", "esm-infra"}, {"-apps-security", "esm-apps"}}

// esmOf finds the ESM archives of an Ubuntu host. A host with either has
// Ubuntu Pro: it is never told to enable it (decided 2026-12-19).
func esmOf(in DebianInput) ESM {
	var e ESM
	for _, a := range esmArchives {
		suite := in.Release + a.suffix
		found := false
		if in.Apt != nil {
			found = slices.ContainsFunc(in.Apt.Lists, func(l model.AptList) bool { return l.Suite == suite || l.Codename == suite })
		}
		if !found {
			found = sourceConfigured(in.AptSources, suite) == store.UsageYes
		}
		if found {
			e.Active = append(e.Active, a.name)
		}
	}
	return e
}

// Reasons of a finding whose fix is only in Ubuntu Pro (FixCause).
const (
	reasonProOnly = "fix only via Ubuntu Pro (ESM)"
	// CauseProOnly is the cause FixCause gives them.
	CauseProOnly = "fix only via Ubuntu Pro"
)

// reasonNoPro ends the reason of a fix only Ubuntu Pro has on a host
// without it.
const reasonNoPro = ": Ubuntu Pro is not enabled on this host (no ESM sources)"

// proOnlyReason says why a fix only Ubuntu Pro has is not installable.
func proOnlyReason(in DebianInput) string {
	if len(in.ESM.Active) == 0 {
		return reasonProOnly + reasonNoPro
	}
	return reasonProOnly + ": " + strings.Join(in.ESM.Active, " and ") + " enabled, but apt does not offer the fix"
}

// ProOnly reports whether a reason of a fix_published finding says its
// fix is only in Ubuntu Pro.
func ProOnly(reason string) bool { return strings.HasPrefix(reason, reasonProOnly) }

// ProNotEnabled reports whether a reason says a fix is only in Ubuntu Pro,
// which the host does not have: the finding waits for enable-esm.
func ProNotEnabled(reason string) bool { return reason == reasonProOnly+reasonNoPro }

// proOnlyWaiting reports whether an outcome is an open finding whose fix
// only Ubuntu Pro has and apt does not offer.
func proOnlyWaiting(outcomes map[string]Outcome) bool {
	for _, o := range outcomes {
		if o.Kind == Vulnerable && o.Finding.State == store.FindingFixPublished && slices.ContainsFunc(o.Finding.Reasons, ProOnly) {
			return true
		}
	}
	return false
}

// enableESM is the apt-sources cause of an Ubuntu host without Ubuntu Pro
// while a fix only Ubuntu Pro has waits for it; a host without such a fix
// is not told to enable it. The action counts only those findings
// (actions.aptSources).
func enableESM(in DebianInput) (store.AptIssue, bool) {
	if !in.Distro.Ubuntu() || in.Apt == nil || len(in.ESM.Active) > 0 || !in.ESM.Waiting {
		return store.AptIssue{}, false
	}
	return store.AptIssue{Variant: store.AptEnableESM, Short: "Ubuntu Pro not enabled",
		Reason: "Ubuntu Pro not enabled (no ESM sources): fixes only Ubuntu Pro has are not installable"}, true
}

// Kernel flavours whose advisories are in ecosystems the feed does not
// import (ADR 0009 amendment): FIPS (Ubuntu:FIPS…), Realtime
// (Ubuntu:Realtime…) and NVIDIA BlueField (Ubuntu:Bluefield…). uname -r
// ends with the flavour: 5.15.0-1060-fips, 5.15.0-1050-azure-fips,
// 6.8.1-1015-realtime, 5.15.0-1040-bluefield.
var unimportedFlavours = []struct{ suffix, name string }{
	{"-fips", "FIPS"}, {"-realtime", "Realtime"}, {"-bluefield", "NVIDIA BlueField"},
}

// ubuntuKernelGaps are the kernel's gaps on an Ubuntu host until M3b PR 3
// matches it: never "up to date" (principle 8).
func ubuntuKernelGaps(in DebianInput) []store.Gap {
	if in.Kernel == nil {
		return []store.Gap{{Short: "Kernel unknown: kernel not checked", Detail: in.KernelUnknown + ": kernel advisories are not matched"}}
	}
	for _, f := range unimportedFlavours {
		if strings.HasSuffix(in.Kernel.Running, f.suffix) {
			return []store.Gap{{Short: "No vulnerability data for the " + f.name + " kernel",
				Detail: fmt.Sprintf("running kernel %s is an Ubuntu %s kernel: Provenum does not import Canonical's %s data, "+
					"so its kernel advisories are not matched (unknown, not up to date)", in.Kernel.Running, f.name, f.name)}}
		}
	}
	return []store.Gap{{Short: "Kernel not checked yet on Ubuntu",
		Detail: "running kernel " + in.Kernel.Running + ": Ubuntu kernel advisories are not matched yet (ROADMAP M3b), " +
			"so the kernel's state is unknown"}}
}
