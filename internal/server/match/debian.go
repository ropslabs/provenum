package match

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Apt is what apt on the host knows, from its latest snapshot (collector
// aptsources).
type Apt struct {
	Lists []model.AptList
	// Available maps "name:arch" to the versions in apt's lists.
	Available map[string][]model.AvailableVersion
}

// NewApt indexes a snapshot's aptsources section.
func NewApt(lists []model.AptList, available []model.AvailablePackage) *Apt {
	a := &Apt{Lists: lists, Available: make(map[string][]model.AvailableVersion, len(available))}
	for _, p := range available {
		a.Available[p.Name+":"+p.Arch] = p.Versions
	}
	return a
}

// Pin priorities apt gives versions when no preferences are set
// (apt_preferences(5)): a list with NotAutomatic 1, with NotAutomatic and
// ButAutomaticUpgrades 100 (backports), any other 500; the installed
// version at least 100.
const (
	prioNotAutomatic = 1
	prioButAutomatic = 100
	prioDefault      = 500
	prioInstalled    = 100
)

// candidate returns the highest version of a binary package that apt
// upgrades to by default (ADR 0010, corrected 2026-12-16), "" if no list
// offers one. Lists with NotAutomatic count only with ButAutomaticUpgrades,
// and a version newer than the installed one counts only if its list's
// priority is at least the installed version's: a backports list
// (priority 100) upgrades a package installed from there, never one whose
// installed version a list of priority 500 offers. installed is "" for a
// package that is not installed. Pins are not evaluated.
func (a *Apt) candidate(name, arch, installed string) string {
	return a.candidates()(name, arch, installed)
}

// candidates returns candidate with the lists' priorities worked out once,
// for many packages.
func (a *Apt) candidates() func(name, arch, installed string) string {
	prio := make(map[string]int, len(a.Lists))
	for _, l := range a.Lists {
		switch {
		case l.Error != "":
		case !l.NotAutomatic:
			prio[l.ID] = prioDefault
		case l.ButAutomaticUpgrades:
			prio[l.ID] = prioButAutomatic
		default:
			prio[l.ID] = prioNotAutomatic
		}
	}
	return func(name, arch, installed string) string { return a.best(prio, name, arch, installed) }
}

func (a *Apt) best(prio map[string]int, name, arch, installed string) string {
	listPrio := func(v model.AvailableVersion) int {
		p := 0
		for _, id := range v.Lists {
			p = max(p, prio[id])
		}
		return p
	}
	iv, inst := parseVersion(installed)
	instPrio := prioInstalled
	if inst {
		for _, v := range a.Available[name+":"+arch] {
			if pv, ok := parseVersion(v.Version); ok && !less(pv, iv) && !less(iv, pv) {
				instPrio = max(instPrio, listPrio(v))
			}
		}
	}
	var best *Version
	for _, v := range a.Available[name+":"+arch] {
		p := listPrio(v)
		pv, ok := parseVersion(v.Version)
		switch {
		case !ok || p < prioButAutomatic:
			continue
		case inst && less(iv, pv) && p < instPrio:
			continue // apt keeps the installed version
		}
		if best == nil || less(best.v, pv) {
			best = &Version{s: v.Version, v: pv}
		}
	}
	if best == nil {
		return ""
	}
	return best.s
}

// Unreadable says why apt's candidates may be incomplete: lists apt
// upgrades to by default that the collector could not read (a compression
// it does not support, such as zstd, or a damaged file); "" if all were read.
// Unreadable is not absent (principle 8): such a list may hold the fix.
func (a *Apt) Unreadable() string {
	n := 0
	var errs []string
	for _, l := range a.Lists {
		if l.Error == "" || (l.NotAutomatic && !l.ButAutomaticUpgrades) {
			continue
		}
		n++
		if !slices.Contains(errs, l.Error) {
			errs = append(errs, l.Error)
		}
	}
	switch n {
	case 0:
		return ""
	case 1:
		return "1 package list could not be read (" + names(errs) + ")"
	}
	return fmt.Sprintf("%d package lists could not be read (%s)", n, names(errs))
}

// DebianInput is everything a match of one asset scope needs, Debian's or
// Ubuntu's (ubuntu.go).
type DebianInput struct {
	Release string // codename, e.g. bookworm, noble
	// Distro is the scope's distribution; the zero value is Debian.
	Distro Distro
	// FeedRelease is the release as the advisory rows name it (Ubuntu's
	// VERSION_ID, 24.04); "" means Release.
	FeedRelease string
	// ESM: Ubuntu Pro's archives enabled on an Ubuntu host.
	ESM ESM
	// Image: the scope is a container, whose fixes come with its image
	// (containers.go).
	Image bool
	// alerts: the alert criteria beyond CISA KEV (ubuntukernel.go).
	alerts     AlertCriteria
	Components []store.Component
	Advisories []store.DebianAdvisory // of the installed sources, in Release
	// Apt is nil when unknown; AptUnknown then says why.
	Apt        *Apt
	AptUnknown string
	// AptLists are the host's apt lists, set with Apt (for ELTS sources).
	AptLists []model.AptList
	// AptSources are the configured source entries; nil: unknown.
	AptSources []model.AptSource
	// CollectedAt is when the apt data was collected; lists older than
	// MaxListAge at that time count as stale.
	CollectedAt time.Time
	MaxListAge  time.Duration
	// Restart is what still runs replaced package files (procmaps).
	Restart Restart
	// Kept: by advisory source, the oldest source version a running
	// process still has loaded after an upgrade (store.LoadedVersion).
	// Its advisories that the installed version fixes stay open, with
	// "restart needed" (lifecycle.go).
	Kept map[string]string
	// Usage is what uses the host's packages (procmaps, privileged).
	Usage Usage
	// Reboot says why a reboot is pending, "" if none is known.
	Reboot string
	// Kernel is nil when unknown; KernelUnknown then says why.
	Kernel        *KernelInput
	KernelUnknown string
	// Uncertain: binary packages ("name:arch") whose origin cannot be told
	// (origin.go), with the reason. Their findings are unconfirmed, and a
	// fix they seem to have does not close one.
	Uncertain map[string]string
	// kernels: Ubuntu's kernel rows the host needs, by variant
	// (kernelVariants); only variants Canonical lists, and the running
	// one. nil on Debian.
	kernels map[string]*sourceRows
}

// kernelOf finds the running kernel by the scope's distribution.
func (in DebianInput) kernelOf(installed map[string][]store.Component) runningKernel {
	if in.Distro.Ubuntu() {
		return ubuntuKernelOf(in, installed)
	}
	return kernelOf(in, installed)
}

// kernelSource reports whether an advisory source is a kernel's: Debian's
// by name (linux, linux-6.12), Ubuntu's when Canonical's data lists it as
// a kernel variant.
func (in DebianInput) kernelSource(src string) bool {
	if in.Distro.Ubuntu() {
		_, ok := in.kernels[src]
		return ok
	}
	return kernelSource(src)
}

// Outcome kinds of one advisory against one installed source package.
const (
	Vulnerable  = "vulnerable"   // a finding is open
	Fixed       = "fixed"        // every installed binary has the fixed version or newer
	NotAffected = "not_affected" // the tracker lists the release as never affected
)

// Outcome is the result for one advisory of one installed source package.
type Outcome struct {
	Kind string
	// Finding is set for Vulnerable (without IDs and times).
	Finding store.Finding
	// FixedVersion is the tracker's fixed version (Fixed).
	FixedVersion string
	// Kernel: compared with the running kernel.
	Kernel bool
	// Loaded is set for Fixed when the advisory is open at the version
	// kept for a restart (DebianInput.Kept): the finding as of that
	// version, without IDs and times. It stays open while a process still
	// maps the replaced files.
	Loaded *store.Finding
}

// installedStates are dpkg states whose files are on disk. config-files
// and not-installed packages are not.
var installedStates = map[string]bool{
	"installed": true, "half-installed": true, "unpacked": true, "half-configured": true,
	"triggers-awaited": true, "triggers-pending": true,
}

// Installed groups the installed deb packages by the source package the
// advisories name (AdvisorySource).
func Installed(components []store.Component) map[string][]store.Component {
	out := map[string][]store.Component{}
	for _, c := range components {
		if c.Kind == "deb" && installedStates[c.Status] {
			src := AdvisorySource(c.SourceName)
			out[src] = append(out[src], c)
		}
	}
	return out
}

// Ecosystem names a Debian release for findings.
func Ecosystem(release string) string { return "Debian:" + release }

// feedRelease is the release as the advisory rows name it.
func (in DebianInput) feedRelease() string {
	if in.FeedRelease != "" {
		return in.FeedRelease
	}
	return in.Release
}

// ecosystem names the scope's release for findings.
func (in DebianInput) ecosystem() string { return in.Distro.Ecosystem(in.feedRelease()) }

// Debian evaluates every advisory of an installed source package.
// The result is keyed by source and advisory ("source\x00advisory").
func Debian(in DebianInput) map[string]Outcome {
	installed := Installed(in.Components)
	global := aptReasons(in)
	kernel := in.kernelOf(installed)
	note := livepatchNote(in)
	out := make(map[string]Outcome, len(in.Advisories))
	for _, a := range in.Advisories {
		bins := installed[a.Source]
		if len(bins) == 0 || a.Release != in.feedRelease() {
			continue
		}
		key := a.Source + "\x00" + a.Advisory
		if in.kernelSource(a.Source) {
			// Only the running kernel's source; the others are a gap.
			if a.Source == kernel.source {
				if o, ok := evaluateKernel(in, a, kernel, installed, global); ok {
					if o.Kind == Vulnerable {
						o.Finding.Usage = kernelUsage()
						if note != "" {
							// Last: the first reason is the fix's cause.
							o.Finding.Reasons = append(o.Finding.Reasons, note)
						}
					}
					out[key] = o
				}
			}
			continue
		}
		o := evaluate(in, a, bins, global)
		if o.Kind == Vulnerable {
			o.Finding.Usage = in.Usage.of(bins)
		}
		if o.Kind == Fixed && openAt(a, in.Kept[a.Source]) {
			f, _, _ := trackerFinding(in, a)
			if in.Distro.Ubuntu() {
				f.TrackerStatus = "" // as evaluate does
			}
			o.Loaded = &f
		}
		out[key] = o
	}
	return out
}

// openAt reports whether a row with a fix is open at a source version:
// the version is below the fixed one. "" (nothing kept) and versions that
// do not parse are not.
func openAt(a store.DebianAdvisory, version string) bool {
	if version == "" || a.Status != "resolved" || a.FixedVersion == "0" {
		return false
	}
	v, ok := parseVersion(version)
	fv, fok := parseVersion(a.FixedVersion)
	return ok && fok && less(v, fv)
}

// trackerFinding starts a finding from a tracker row and parses its fixed
// version (nil when there is no fix, or it is invalid: then unconfirmed).
func trackerFinding(in DebianInput, a store.DebianAdvisory) (f store.Finding, fixed *Version, notAffected bool) {
	f = store.Finding{Ecosystem: in.ecosystem(), Source: a.Source, Advisory: a.Advisory, TrackerStatus: a.Status,
		Urgency: a.Urgency, NoDSA: a.NoDSA, NoDSAReason: a.NoDSAReason}
	switch a.Status {
	case "resolved":
		if a.FixedVersion == "0" {
			return f, nil, true
		}
		v, ok := parseVersion(a.FixedVersion)
		if !ok { // the feed parser refuses these; never guess
			f.Unconfirmed = fmt.Sprintf(unconfirmedFixedVersion+"%q"+unconfirmedInvalidVersion, a.FixedVersion)
		} else {
			fixed = &Version{s: a.FixedVersion, v: v}
		}
		f.FixedVersion = a.FixedVersion
	case "undetermined":
		f.Unconfirmed = unconfirmedUndetermined + a.Source + " in " + in.feedRelease() + " is affected"
	case "open":
	default:
		f.Unconfirmed = fmt.Sprintf(unconfirmedStatus+"%q", a.Status)
	}
	return f, fixed, false
}

func evaluate(in DebianInput, a store.DebianAdvisory, bins []store.Component, global []string) Outcome {
	f, fixed, notAffected := trackerFinding(in, a)
	if notAffected {
		return Outcome{Kind: NotAffected}
	}

	var lowest *Version
	for _, b := range bins {
		sv, ok := parseVersion(b.SourceVersion)
		uncertain := in.Uncertain[b.Ref()]
		switch {
		case !ok:
			f.Unconfirmed = fmt.Sprintf(unconfirmedInstalled+"%q of %s"+unconfirmedInvalidVersion, b.SourceVersion, b.Name)
		case uncertain != "":
			// Never "fixed" while its origin cannot be told (ADR 0015).
			if f.Unconfirmed == "" {
				f.Unconfirmed = uncertain
			}
		case fixed != nil && !less(sv, fixed.v):
			continue // this binary has the fix
		}
		fb := store.FindingBinary{Name: b.Name, Arch: b.Arch, Version: b.Version, SourceVersion: b.SourceVersion}
		if in.Apt != nil {
			fb.Candidate = in.Apt.candidate(b.Name, b.Arch, b.Version)
		}
		f.Binaries = append(f.Binaries, fb)
		if ok && (lowest == nil || less(sv, lowest.v)) {
			lowest = &Version{s: b.SourceVersion, v: sv}
		}
	}
	if len(f.Binaries) == 0 {
		return Outcome{Kind: Fixed, FixedVersion: a.FixedVersion}
	}
	sort.Slice(f.Binaries, func(i, j int) bool {
		if f.Binaries[i].Name != f.Binaries[j].Name {
			return f.Binaries[i].Name < f.Binaries[j].Name
		}
		return f.Binaries[i].Arch < f.Binaries[j].Arch
	})
	if lowest != nil {
		f.Installed = lowest.s
	} else {
		f.Installed = f.Binaries[0].SourceVersion
	}

	f.State = store.FindingAffected
	if fixed != nil {
		f.State, f.Reasons = fixState(in, a.Source, f.Binaries, *fixed, global)
		switch {
		case a.ProOnly && f.State == store.FindingFixPublished && in.Image:
			// Not in the public images: pulling or rebuilding one does not
			// bring it, so for the container there is no fix (containers.go).
			f.State, f.Reasons = store.FindingAffected, []string{reasonProImage}
		case a.ProOnly && f.State == store.FindingFixPublished:
			// First, so that FixCause and the summary name it.
			f.Reasons = append([]string{proOnlyReason(in)}, f.Reasons...)
		}
	}
	if in.Distro.Ubuntu() {
		// Canonical's data has no status of its own: fixed or not, which
		// the state already says.
		f.TrackerStatus = ""
	}
	return Outcome{Kind: Vulnerable, Finding: f}
}

// Version is a parsed Debian version with its text.
type Version struct {
	s string
	v debversion.Version
}

// Reasons of a fix_published finding that are not host-wide; FixCause
// sorts them into causes.
const (
	reasonCandidateUnknown = "apt candidate unknown: "
	reasonNotInSources     = "not in the configured package sources: "
	reasonNotComparable    = "candidate version not comparable: "
	reasonOlderPrefix      = "the configured package sources offer "
	reasonOlderSuffix      = ", older than the fix"
	reasonNotAutoPrefix    = "a fixed version is in "
	reasonNotAutoSuffix    = ", which apt installs from only on request or for packages installed from there"
)

// Causes of a fix_published finding without a host-wide cause, as the
// summary counts them (decided 2026-12-08).
const (
	CauseListsUnknown    = "package lists unknown (aptsources failed)"
	CauseListsUnreadable = "package lists not readable"
	CauseNotInSources    = "not in the configured package sources"
	CauseNotComparable   = "candidate version not comparable"
	CauseOlderInSources  = "only an older version in the package sources"
	CauseOther           = "other"
)

// Why a finding is unconfirmed (ADR 0010); UnconfirmedCause sorts them.
const (
	unconfirmedUndetermined   = "Debian has not determined yet whether "
	unconfirmedStatus         = "unknown tracker status "
	unconfirmedFixedVersion   = "the fixed version "
	unconfirmedInstalled      = "the installed source version "
	unconfirmedInvalidVersion = " is not a valid Debian version"
	unconfirmedKernel         = " is not from a Debian package; compared with the newest installed image "
)

// Causes of unconfirmed findings, as the summary counts them.
const (
	UnconfirmedUndetermined  = "Debian has not determined yet whether the package is affected"
	UnconfirmedTrackerStatus = "unknown tracker status"
	UnconfirmedFixedVersion  = "the fixed version is not a valid Debian version"
	UnconfirmedInstalled     = "the installed version is not a valid Debian version"
	UnconfirmedRunningKernel = "the running kernel is not from a Debian package"
	UnconfirmedNoVariantData = "no data for the running kernel's variant (would be an alert)"
	UnconfirmedOrigin        = "the package may be from another repository"
)

// UnconfirmedCause sorts the reason of an unconfirmed finding into one of
// the causes above, CauseOther if it is none of them.
func UnconfirmedCause(reason string) string {
	switch {
	case strings.HasPrefix(reason, unconfirmedUndetermined):
		return UnconfirmedUndetermined
	case strings.HasPrefix(reason, unconfirmedStatus):
		return UnconfirmedTrackerStatus
	case strings.HasPrefix(reason, unconfirmedFixedVersion) && strings.HasSuffix(reason, unconfirmedInvalidVersion):
		return UnconfirmedFixedVersion
	case strings.HasPrefix(reason, unconfirmedInstalled) && strings.Contains(reason, unconfirmedInvalidVersion):
		return UnconfirmedInstalled
	case strings.HasPrefix(reason, "the running kernel ") && strings.Contains(reason, unconfirmedKernel):
		return UnconfirmedRunningKernel
	case strings.HasPrefix(reason, unconfirmedOrigin):
		return UnconfirmedOrigin
	case NoVariantData(reason):
		return UnconfirmedNoVariantData
	}
	return CauseOther
}

// FixCause sorts a reason of a fix_published finding into one of the
// causes above. Provenum does not evaluate apt pinning, so a pin is not a
// cause of its own: a pinned package shows the version the lists offer.
func FixCause(reason string) string {
	switch {
	case ProOnly(reason):
		return CauseProOnly
	case reason == AptUnknown:
		return CauseListsUnknown
	case strings.HasPrefix(reason, reasonCandidateUnknown):
		return CauseListsUnreadable
	case strings.HasPrefix(reason, reasonNotInSources):
		return CauseNotInSources
	case strings.HasPrefix(reason, reasonNotComparable):
		return CauseNotComparable
	case strings.HasPrefix(reason, reasonOlderPrefix) && strings.HasSuffix(reason, reasonOlderSuffix),
		strings.HasPrefix(reason, reasonNotAutoPrefix) && strings.HasSuffix(reason, reasonNotAutoSuffix):
		return CauseOlderInSources
	}
	return CauseOther
}

// fixState decides between fix_available and fix_published (ADR 0010).
func fixState(in DebianInput, src string, bins []store.FindingBinary, fixed Version, global []string) (string, []string) {
	if in.Apt == nil {
		return store.FindingFixPublished, []string{in.AptUnknown}
	}
	var missing, notComparable []string
	older := map[string][]string{} // candidate source version -> binaries
	for _, b := range bins {
		if b.Candidate == "" {
			missing = append(missing, b.Name)
			continue
		}
		cs, ok := candidateSource(b.Version, b.SourceVersion, b.Candidate)
		var cv debversion.Version
		if ok {
			cv, ok = parseVersion(cs)
		}
		switch {
		case !ok:
			notComparable = append(notComparable, fmt.Sprintf("%s %s (installed %s from source version %s)", b.Name, b.Candidate, b.Version, b.SourceVersion))
		case less(cv, fixed.v):
			older[cs] = append(older[cs], b.Name)
		}
	}
	if len(missing)+len(notComparable)+len(older) == 0 {
		return store.FindingFixAvailable, nil
	}
	reasons := slices.Clone(global)
	if u := in.Apt.Unreadable(); u != "" {
		return store.FindingFixPublished, append(reasons, reasonCandidateUnknown+u)
	}
	if len(missing) > 0 {
		reasons = append(reasons, reasonNotInSources+names(missing))
	}
	for _, nc := range notComparable {
		reasons = append(reasons, reasonNotComparable+nc)
	}
	versions := make([]string, 0, len(older))
	for v := range older {
		versions = append(versions, v)
	}
	slices.Sort(versions)
	for _, v := range versions {
		reasons = append(reasons, fmt.Sprintf(reasonOlderPrefix+"%s %s at most (%s)"+reasonOlderSuffix, src, v, names(older[v])))
	}
	if len(older) > 0 {
		if l := in.Apt.notAutomaticFix(bins, fixed); l != "" {
			reasons = append(reasons, reasonNotAutoPrefix+l+reasonNotAutoSuffix)
		}
	}
	return store.FindingFixPublished, reasons
}

// notAutomaticFix names a list apt does not upgrade from by default
// (NotAutomatic, such as backports) that offers one of bins at or above
// the fixed source version; "" if none does. The binary version stands in
// for the source version (equal but for a binNMU or binary-only epoch).
func (a *Apt) notAutomaticFix(bins []store.FindingBinary, fixed Version) string {
	byID := make(map[string]model.AptList, len(a.Lists))
	for _, l := range a.Lists {
		byID[l.ID] = l
	}
	for _, b := range bins {
		for _, v := range a.Available[b.Name+":"+b.Arch] {
			cs, ok := candidateSource(b.Version, b.SourceVersion, v.Version)
			var cv debversion.Version
			if ok {
				cv, ok = parseVersion(cs)
			}
			if !ok || less(cv, fixed.v) {
				continue
			}
			for _, id := range v.Lists {
				if l := byID[id]; l.NotAutomatic && l.Error == "" {
					return cmp.Or(l.Codename, l.Suite, "a NotAutomatic list")
				}
			}
		}
	}
	return ""
}

// names lists up to three names and counts the rest.
func names(list []string) string {
	if len(list) <= 3 {
		return strings.Join(list, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(list[:3], ", "), len(list)-3)
}

// aptReasons are the host-wide reasons why a fix may not be installable:
// no security repository, stale lists (ADR 0010).
func aptReasons(in DebianInput) []string {
	var reasons []string
	for _, is := range aptIssues(in) {
		if is.Variant == store.AptEnableESM {
			continue // only the fixes Ubuntu Pro alone has wait for it
		}
		reasons = append(reasons, is.Reason)
	}
	return reasons
}

// SecurityListsMaxAge is how old the newest list of a release's security
// suite may be (measured by its mtime, which apt sets to the server's
// Last-Modified) when lists of other suites are newer; apt_lists_max_age
// when that is longer. Debian and Ubuntu publish to their security suites
// every few days (largest gap 3 days in the 90 days before 2026-12-21,
// counted from the DSAs and the USNs for 24.04), and Debian's security
// Release is valid for 7 days (Valid-Until): a quiet week is not a mirror
// that stands still.
const SecurityListsMaxAge = 7 * 24 * time.Hour

// aptIssues are the host-wide causes in the package sources, at most one
// per variant of an apt-sources action (ADR 0010, decided 2026-12-08).
// A missing list is not a missing repository: the configured sources
// (collector aptsources, 2026-12-08) decide between "apt update" and "add
// the repository"; without them the reason says both are possible.
func aptIssues(in DebianInput) []store.AptIssue {
	if in.Apt == nil || in.Release == "" {
		return nil
	}
	security := in.Release + "-security"
	hasLists, hasSecurity := false, false
	var newest, newestSecurity time.Time
	for _, l := range in.Apt.Lists {
		// A list that could not be read still exists (and has its age):
		// it is not a missing repository.
		if l.Codename == security || l.Suite == security {
			hasSecurity = true
			if l.ModifiedAt.After(newestSecurity) {
				newestSecurity = l.ModifiedAt
			}
		}
		if l.Codename == in.Release || strings.HasPrefix(l.Codename, in.Release+"-") {
			hasLists = true
			if l.ModifiedAt.After(newest) {
				newest = l.ModifiedAt
			}
		}
	}
	configured := sourceConfigured(in.AptSources, security) // yes, no or unknown
	var refresh, refreshShort []string
	var issues []store.AptIssue
	switch {
	case !hasLists:
		refresh = append(refresh, "no package lists for "+in.Release+" (apt update has not run, or the lists were removed)")
		refreshShort = append(refreshShort, "no package lists")
	case !hasSecurity && configured == store.UsageYes:
		refresh = append(refresh, security+" is configured, but apt has no package list for it (apt update has not run since it was added)")
		refreshShort = append(refreshShort, "no package list for "+security)
	}
	switch {
	case hasSecurity || configured == store.UsageYes:
	case configured == store.UsageNo:
		issues = append(issues, store.AptIssue{Variant: store.AptAddSecurity, Suite: security,
			Reason: "security repository not configured (no source for " + security + ")"})
	case hasLists: // sources unknown: an older collector, or a file it could not read
		issues = append(issues, store.AptIssue{Variant: store.AptAddSecurity, Suite: security,
			Reason: "no package list for " + security + " (the security repository is not configured, or apt update has not run since it was added)"})
	}
	if !newest.IsZero() && in.MaxListAge > 0 && in.CollectedAt.Sub(newest) > in.MaxListAge {
		days := int(math.Floor(in.CollectedAt.Sub(newest).Hours() / 24))
		refresh = append(refresh, fmt.Sprintf("apt lists %d days old", days))
		refreshShort = append(refreshShort, fmt.Sprintf("apt lists %d days old", days))
	}
	// The security suite on its own: a security mirror that stands still
	// next to fresh lists of the other suites (updates, a third-party
	// repository named after the release) is hidden in the newest list.
	// Said only when the security list is not that newest list.
	if !newestSecurity.IsZero() && newestSecurity.Before(newest) && in.MaxListAge > 0 &&
		in.CollectedAt.Sub(newestSecurity) > max(SecurityListsMaxAge, in.MaxListAge) {
		days := int(math.Floor(in.CollectedAt.Sub(newestSecurity).Hours() / 24))
		refresh = append(refresh, fmt.Sprintf("%s lists %d days old", security, days))
		refreshShort = append(refreshShort, fmt.Sprintf("security lists %d days old", days))
	}
	if len(refresh) > 0 {
		issues = append(issues, store.AptIssue{Variant: store.AptRefresh, Reason: strings.Join(refresh, "; "),
			Short: strings.Join(refreshShort, ", ")})
	}
	if is, ok := enableESM(in); ok {
		issues = append(issues, is)
	}
	return issues
}

// sourceConfigured says whether a deb source for suite is configured: yes,
// no, or unknown (sources not collected, or a file could not be read).
func sourceConfigured(sources []model.AptSource, suite string) string {
	if sources == nil {
		return store.UsageUnknown
	}
	unknown := false
	for _, s := range sources {
		if s.Error != "" {
			unknown = true
			continue
		}
		if slices.Contains(s.Types, "deb") && slices.Contains(s.Suites, suite) {
			return store.UsageYes
		}
	}
	if unknown {
		return store.UsageUnknown
	}
	return store.UsageNo
}

// InstalledState reports whether a dpkg state has the package's files on
// disk (config-files and not-installed have not).
func InstalledState(status string) bool { return installedStates[status] }
