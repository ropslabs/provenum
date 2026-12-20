package match

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Ubuntu's kernel (M3b PR 3). Verified 2026-12-20 against the Packages
// indices of noble-updates and jammy-updates, the linux 6.8.0-155.155
// source package (debian/rules.d/0-common-vars.mk, 2-binary-arch.mk) and
// Canonical's OSV data of 2026-12-18:
//   - Canonical names the kernel by its variant: the source package that
//     builds the unsigned image and the modules (linux, linux-hwe-6.17,
//     linux-aws, linux-aws-7.0, linux-lowlatency-hwe-6.11; 54 variants
//     for 24.04), never linux-signed-*;
//   - the signed image linux-image-<abi>-<flavour> is built by
//     linux-signed[-<variant>], which AdvisorySource maps to the variant;
//     its version may carry the signing upload's "+1" (6.17.0-42.42+1 of
//     linux-hwe-6.17 6.17.0-42.42);
//   - the version is <release>-<abinum>.<upload>, uname -r is
//     <release>-<abinum>-<flavour>, and uname -v begins with
//     "#<upload>-Ubuntu" (KBUILD_BUILD_VERSION="$(uploadnum)"), so the
//     running build is <release>-<abinum>.<upload>: 6.8.0-51.52,
//     6.8.0-51.52~22.04.1, 6.8.0-155.155.1;
//   - the meta packages (linux-image-generic, linux-image-generic-hwe-24.04,
//     linux-image-aws; source linux-meta[-<variant>]) have the kernel's
//     version, and some move to a newer series: on noble
//     linux-image-generic-hwe-24.04 depends on linux-hwe-7.0 now,
//     linux-image-aws on linux-aws-7.0. So the next kernel apt installs
//     may be of another variant, whose own row decides whether it has
//     the fix.
//
// A variant missing from an advisory's list has no data for it: unknown,
// never "not affected" (decided 2026-12-19). Such an advisory has no row
// for the variant, so it yields no outcome: no finding opens, and an open
// one stays as it is (lifecycle: listed and installed, no outcome).

var (
	// kernelVariantRE: names of Ubuntu's kernel sources. Canonical's data
	// decides which of them is a kernel (store.UbuntuKernelAdvisories);
	// linux-firmware matches too and has no kernel rows.
	kernelVariantRE = regexp.MustCompile(`^linux(-[a-z0-9][a-z0-9.+]*)*$`)
	ubuntuBuildRE   = regexp.MustCompile(`^#([0-9]+(?:\.[0-9]+)*(?:~[0-9][0-9.]*)?)-Ubuntu\b`)
	ubuntuABIRE     = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-`)
	ubuntuMetaRE    = regexp.MustCompile(`^linux-meta(-[a-z0-9][a-z0-9.+-]*)?$`)
	seriesSuffixRE  = regexp.MustCompile(`-[0-9]+\.[0-9]+$`)
)

// ubuntuBuildVersion is the version the running Ubuntu kernel was built
// from (uname -r and uname -v), "" when they do not tell.
func ubuntuBuildVersion(running, build string) string {
	a := ubuntuABIRE.FindStringSubmatch(running)
	b := ubuntuBuildRE.FindStringSubmatch(strings.TrimSpace(build))
	if a == nil || b == nil {
		return ""
	}
	return a[1] + "." + b[1]
}

// ubuntuKernelOf finds the running kernel of an Ubuntu host: its variant
// is the source of the running image's package (AdvisorySource), its
// version the build uname tells.
func ubuntuKernelOf(in DebianInput, installed map[string][]store.Component) runningKernel {
	k := in.Kernel
	if k == nil {
		return runningKernel{gaps: []store.Gap{{Short: "Kernel unknown: kernel not checked", Detail: in.KernelUnknown + ": kernel advisories are not matched"}}}
	}
	for _, f := range unimportedFlavours {
		if strings.HasSuffix(k.Running, f.suffix) {
			return runningKernel{gaps: []store.Gap{{Short: "No vulnerability data for the " + f.name + " kernel",
				Detail: fmt.Sprintf("running kernel %s is an Ubuntu %s kernel: Provenum does not import Canonical's %s data, "+
					"so its kernel advisories are not matched (unknown, not up to date)", k.Running, f.name, f.name)}}}
		}
	}
	if k.RunningPackage == "" {
		return runningKernel{gaps: []store.Gap{{Short: "Kernel not from Ubuntu: kernel not checked",
			Detail: fmt.Sprintf("running kernel %s is not from an Ubuntu package (WSL, custom build): kernel advisories are not matched", k.Running)}}}
	}
	var image store.Component
	for _, comps := range installed {
		for _, c := range comps {
			if c.Name == k.RunningPackage {
				image = c
			}
		}
	}
	variant := AdvisorySource(image.SourceName)
	if image.Name == "" || !kernelVariantRE.MatchString(variant) {
		return runningKernel{gaps: []store.Gap{{Short: "Kernel not from Ubuntu: kernel not checked",
			Detail: fmt.Sprintf("running kernel %s (package %s) is not an Ubuntu kernel package: kernel advisories are not matched", k.Running, k.RunningPackage)}}}
	}
	rk := runningKernel{source: variant, image: image}
	if b := ubuntuBuildVersion(k.Running, k.Build); b != "" {
		abi := ubuntuABIRE.FindStringSubmatch(k.Running)[1]
		if v, ok := parseVersion(b); ok && strings.HasPrefix(image.Version, abi+".") {
			rk.version, rk.exact = Version{s: b, v: v}, true
		}
	}
	if !rk.exact {
		rk.gaps = append(rk.gaps, store.Gap{Short: "Kernel build unknown: fixed kernel findings stay open",
			Detail: fmt.Sprintf("build of the running kernel unknown (uname -v %q): compared by the version of %s, so no kernel finding closes",
				k.Build, image.Name)})
		v, ok := parseVersion(image.Version)
		if !ok {
			return runningKernel{gaps: []store.Gap{{Short: "Kernel version unreadable: kernel not checked",
				Detail: fmt.Sprintf("kernel image %s has an invalid version %q: kernel advisories are not matched", image.Name, image.Version)}}}
		}
		rk.version = Version{s: image.Version, v: v}
	}
	for _, v := range ubuntuImageVariants(in, installed) {
		if v != variant {
			rk.gaps = append(rk.gaps, store.Gap{Short: "Installed kernel " + v + " not running: not checked",
				Detail: "kernel " + v + " is installed but not running: its advisories are not matched"})
		}
	}
	return rk
}

// ubuntuImageVariants are the variants of the installed kernel images.
func ubuntuImageVariants(in DebianInput, installed map[string][]store.Component) []string {
	if in.Kernel == nil {
		return nil
	}
	var out []string
	for src, comps := range installed {
		if !kernelVariantRE.MatchString(src) {
			continue
		}
		for _, img := range in.Kernel.Images {
			if slices.ContainsFunc(comps, func(c store.Component) bool { return c.Name == img.Package }) && !slices.Contains(out, src) {
				out = append(out, src)
			}
		}
	}
	slices.Sort(out)
	return out
}

// ubuntuMeta is an installed kernel meta package and the next kernel apt
// would install through it.
type ubuntuMeta struct {
	comp      store.Component
	variant   string // of the installed version: linux-meta-hwe-6.17 → linux-hwe-6.17
	candidate string // apt's candidate; "" when unknown
	// next is the variant of the candidate: the same, or the variant with
	// the candidate's series when the meta package moved on
	// (linux-hwe-6.17 → linux-hwe-7.0, linux-aws → linux-aws-7.0).
	next string
}

// ubuntuMetas are the installed kernel meta packages with apt's candidate.
func ubuntuMetas(in DebianInput, installed map[string][]store.Component) []ubuntuMeta {
	var out []ubuntuMeta
	for src, comps := range installed {
		m := ubuntuMetaRE.FindStringSubmatch(src)
		if m == nil {
			continue
		}
		for _, c := range comps {
			um := ubuntuMeta{comp: c, variant: "linux" + m[1]}
			if in.Apt != nil {
				um.candidate = in.Apt.candidate(c.Name, c.Arch, c.Version)
			}
			if um.candidate != "" {
				um.next = um.variant
				if s := series(um.candidate); s != "" && s != series(c.Version) {
					um.next = seriesSuffixRE.ReplaceAllString(um.variant, "") + "-" + s
				}
			}
			out = append(out, um)
		}
	}
	slices.SortFunc(out, func(a, b ubuntuMeta) int { return strings.Compare(a.comp.Name, b.comp.Name) })
	return out
}

// sameLine reports whether two variants are one line apart from their
// series: linux-hwe-6.17 and linux-hwe-7.0, linux-aws and linux-aws-7.0.
func sameLine(a, b string) bool {
	return seriesSuffixRE.ReplaceAllString(a, "") == seriesSuffixRE.ReplaceAllString(b, "")
}

// kernelVariants are the variants whose rows an Ubuntu host needs: its
// running kernel's, its installed images', its meta packages' next
// kernels', and those of its open findings that are not among
// Canonical's other rows (a kernel variant no longer running).
func kernelVariants(in DebianInput, installed map[string][]store.Component, rk runningKernel, srcs map[string]*sourceRows, open map[string][]string) []string {
	want := map[string]bool{}
	if rk.source != "" {
		want[rk.source] = true
	}
	for _, v := range ubuntuImageVariants(in, installed) {
		want[v] = true
	}
	for _, m := range ubuntuMetas(in, installed) {
		if m.next != "" && kernelVariantRE.MatchString(m.next) {
			want[m.next] = true
		}
	}
	for src := range open {
		if sr := srcs[src]; (sr == nil || len(sr.rows) == 0) && kernelVariantRE.MatchString(src) {
			want[src] = true
		}
	}
	out := make([]string, 0, len(want))
	for v := range want {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// readUbuntuKernel reads the kernel rows of variants in a release in the
// tracker's form: Pro and standard rows merged as for any source
// (UbuntuRows).
func readUbuntuKernel(v store.MatchView, release string, names []string) ([]store.DebianAdvisory, error) {
	var rows []store.UbuntuAdvisory
	for _, n := range names {
		rs, err := v.UbuntuKernelAdvisories(release, n)
		if err != nil {
			return nil, err
		}
		rows = append(rows, rs...)
	}
	return UbuntuRows(rows), nil
}

// noVariantData is the gap of a running kernel variant without any row in
// the release: unknown, never up to date.
func noVariantData(rk runningKernel, release string) store.Gap {
	return store.Gap{Short: "No vulnerability data for kernel " + rk.source,
		Detail: fmt.Sprintf("Canonical's data lists no advisory for the kernel variant %s in %s (running kernel %s): "+
			"its kernel advisories are not matched (unknown, not up to date)", rk.source, release, rk.image.Name)}
}

// ubuntuKernelFixState decides how a kernel fix reaches the running
// kernel of an Ubuntu host: an installed image has it (reboot), or the
// next kernel a meta package brings has it (upgrade, then reboot). The
// next kernel may be of another variant (ubuntuMeta.next): its own row
// decides, and a variant the advisory does not list leaves it unknown.
func ubuntuKernelFixState(in DebianInput, rk runningKernel, a store.DebianAdvisory, fixed Version, installed map[string][]store.Component,
	global []string) (state string, reasons []string, reboot bool, upgrade *store.FindingBinary) {
	// An installed image of its variant with the fix, or of another
	// variant whose row says it has it.
	for _, img := range in.Kernel.Images { // newest first
		if img.Package == rk.image.Name {
			continue
		}
		for _, v := range ubuntuImageVariants(in, installed) {
			if !slices.ContainsFunc(installed[v], func(c store.Component) bool { return c.Name == img.Package }) {
				continue
			}
			if fix, ok := in.kernelFix(v, a.Advisory, rk.source, fixed); ok && atLeastVersion(img.Version, fix) {
				return store.FindingFixAvailable, []string{fmt.Sprintf("fixed kernel %s (%s) installed, not running: reboot needed", img.Release, img.Version)}, true, nil
			}
		}
	}
	if in.Apt == nil {
		return store.FindingFixPublished, []string{in.AptUnknown}, false, nil
	}
	reasons = slices.Clone(global)
	var metas []ubuntuMeta
	for _, m := range ubuntuMetas(in, installed) {
		if sameLine(m.variant, rk.source) {
			metas = append(metas, m)
		}
	}
	var why []string
	for _, m := range metas {
		if m.candidate == "" {
			continue
		}
		cand, ok := parseVersion(m.candidate)
		if !ok {
			continue
		}
		fb := &store.FindingBinary{Name: m.comp.Name, Arch: m.comp.Arch, Version: m.comp.Version, SourceVersion: m.comp.SourceVersion, Candidate: m.candidate}
		if m.next == rk.source {
			if !less(cand, fixed.v) {
				return store.FindingFixAvailable, []string{fmt.Sprintf("%s %s in the configured package sources; reboot needed after the upgrade", m.comp.Name, m.candidate)}, false, fb
			}
			why = append(why, fmt.Sprintf("the configured package sources offer %s %s at most (%s), older than the fix", rk.source, m.candidate, m.comp.Name))
			continue
		}
		r, listed := in.kernelRow(m.next, a.Advisory)
		switch {
		case !listed:
			why = append(why, fmt.Sprintf("the configured package sources offer %s %s (%s), which Canonical's data does not list for this advisory: whether it has the fix is unknown",
				m.next, m.candidate, m.comp.Name))
		case r.Status != "resolved":
			why = append(why, fmt.Sprintf("the configured package sources offer %s %s (%s), which has no fix yet", m.next, m.candidate, m.comp.Name))
		case atLeastVersion(m.candidate, r.FixedVersion):
			return store.FindingFixAvailable, []string{fmt.Sprintf("%s %s (%s, fixed in %s) in the configured package sources; reboot needed after the upgrade",
				m.comp.Name, m.candidate, m.next, r.FixedVersion)}, false, fb
		default:
			why = append(why, fmt.Sprintf("the configured package sources offer %s %s at most (%s; fixed in %s), older than the fix",
				m.next, m.candidate, m.comp.Name, r.FixedVersion))
		}
	}
	if u := in.Apt.Unreadable(); u != "" {
		return store.FindingFixPublished, append(reasons, "apt candidate unknown: "+u), false, nil
	}
	if len(why) == 0 {
		why = []string{"no kernel meta package of " + rk.source + " with a candidate in the configured package sources (such as linux-image-generic or linux-image-generic-hwe-" + in.feedRelease() + ")"}
	}
	return store.FindingFixPublished, append(reasons, why...), false, nil
}

// kernelRow is an advisory's row for a kernel variant, if the variant's
// rows were read and list it.
func (in DebianInput) kernelRow(variant, advisory string) (store.DebianAdvisory, bool) {
	sr := in.kernels[variant]
	if sr == nil {
		return store.DebianAdvisory{}, false
	}
	i, ok := sr.index[advisory]
	if !ok {
		return store.DebianAdvisory{}, false
	}
	return sr.rows[i], true
}

// kernelFix is the fixed version of an advisory in a variant: the running
// one's is known; another's comes from its row, if it lists the advisory
// with a fix.
func (in DebianInput) kernelFix(variant, advisory, running string, fixed Version) (string, bool) {
	if variant == running {
		return fixed.s, true
	}
	r, ok := in.kernelRow(variant, advisory)
	if !ok || r.Status != "resolved" {
		return "", false
	}
	return r.FixedVersion, true
}

// atLeastVersion reports whether version is at or above fix; false when
// either does not parse.
func atLeastVersion(version, fix string) bool {
	v, ok := parseVersion(version)
	f, okF := parseVersion(fix)
	return ok && okF && !less(v, f)
}

// Livepatch (decided 2026-12-19, ADR 0010 amendment): a live patch never
// closes a kernel finding nor leaves out host-reboot, since which CVEs it
// covers is not checked (Canonical's LSN data, later). Kernel findings get
// the note, and the host the gap.
const reasonLivepatch = "Livepatch active, coverage not checked"

// livepatchNote is the note of a kernel finding on a host with live
// patches enabled, "" without.
func livepatchNote(in DebianInput) string {
	if in.Kernel == nil || len(in.Kernel.Livepatches) == 0 {
		return ""
	}
	return reasonLivepatch + " (" + names(in.Kernel.Livepatches) + ")"
}

// livepatchGap is the host's gap while live patches are enabled.
func livepatchGap(in DebianInput) (store.Gap, bool) {
	if in.Kernel == nil || len(in.Kernel.Livepatches) == 0 {
		return store.Gap{}, false
	}
	return store.Gap{Short: reasonLivepatch,
		Detail: "live patches enabled (" + names(in.Kernel.Livepatches) + "): which advisories they cover is not checked, " +
			"so kernel findings stay open and a reboot into the fixed kernel is still needed"}, true
}

// A CVE that Canonical lists for the release, but not for the running
// kernel's variant, has no data for it, like any CVE not listing it. One
// that would be an alert must not stay out of sight on that account
// (maintainer, 2026-12-20): in CISA KEV, on the watchlist or with an EPSS
// score at or above the alert threshold (ADR 0015), it is an unconfirmed
// finding ("to check", never fixed, no action), which the summary shows
// among the unconfirmed findings, a known exploited one also among the
// known exploited vulnerabilities without a fix, a watched one on the
// watchlist; and the host has a gap. The others, which would never be an
// alert, only count in a note on the host: it does not make the host's
// state unknown.
const unconfirmedNoVariant = "no data for kernel variant "

// NoVariantData reports whether an unconfirmed reason is a CVE without
// data for the running kernel's variant that would be an alert.
func NoVariantData(reason string) bool { return strings.HasPrefix(reason, unconfirmedNoVariant) }

// reasonNoLongerAlert closes an unconfirmed finding of a CVE without data
// for the variant once it would no longer be an alert: it was open only
// for that.
const reasonNoLongerAlert = "no longer in CISA KEV, on the watchlist or above the EPSS alert threshold, and Canonical's data has no entry for the kernel variant"

// AlertCriteria are the alert classes of ADR 0015 beyond CISA KEV, which a
// kernel CVE without data for the running variant is checked against.
type AlertCriteria struct {
	// EPSSMin: an EPSS score at or above it is an alert (the running
	// kernel is in use); 0: EPSS raises no alert (stale data, or the class
	// turned off).
	EPSSMin float64
	// Watched reports whether a finding is on the operator's watchlist;
	// nil: the watchlist is empty.
	Watched func(store.Finding) bool
}

// kernelFacts are what the kernel rows of a release say beyond one
// variant: the advisories they list, and those in CISA KEV or with an
// EPSS score at or above the threshold.
type kernelFacts struct {
	advisories []string
	alerting   map[string]bool
}

// kernelFactsCache keeps kernelFacts of one release, ubuntu-osv, KEV and
// EPSS generation and EPSS threshold.
type kernelFactsCache struct {
	mu  sync.Mutex
	key string
	f   kernelFacts
}

func (c *kernelFactsCache) get(v store.MatchView, gen int64, release string, epssMin float64) (kernelFacts, error) {
	kev, err := v.FeedState(feeds.KEVFeed)
	if err != nil {
		return kernelFacts{}, err
	}
	epss, err := v.FeedState(feeds.EPSSFeed)
	if err != nil {
		return kernelFacts{}, err
	}
	key := fmt.Sprintf("%d\x00%d\x00%d\x00%g\x00%s", gen, kev.Gen, epss.Gen, epssMin, release)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == key {
		return c.f, nil
	}
	all, ids, err := v.UbuntuKernelFacts(release, epssMin)
	if err != nil {
		return kernelFacts{}, err
	}
	f := kernelFacts{advisories: all, alerting: make(map[string]bool, len(ids))}
	for _, id := range ids {
		f.alerting[id] = true
	}
	c.key, c.f = key, f // older generations are not needed again
	return f, nil
}

// missingVariant finds what the running variant has no data for: the
// advisories that would be alerts as unconfirmed outcomes, the host's gap
// for them and the note on the others.
func missingVariant(in DebianInput, rk runningKernel, release string, facts kernelFacts) (map[string]Outcome, []store.Gap) {
	sr := in.kernels[rk.source]
	if rk.source == "" || sr == nil {
		return nil, nil
	}
	out := map[string]Outcome{}
	var alerts []string
	quiet := 0
	for _, adv := range facts.advisories {
		if _, ok := sr.index[adv]; ok {
			continue
		}
		f := store.Finding{Ecosystem: in.ecosystem(), Source: rk.source, Advisory: adv, State: store.FindingAffected,
			Unconfirmed: fmt.Sprintf(unconfirmedNoVariant+"%s in %s: Canonical lists this CVE for other kernel variants only", rk.source, release),
			Installed:   rk.version.s, Usage: kernelUsage(),
			Binaries: []store.FindingBinary{{Name: rk.image.Name, Arch: rk.image.Arch, Version: rk.image.Version, SourceVersion: rk.version.s}}}
		if !facts.alerting[adv] && (in.alerts.Watched == nil || !in.alerts.Watched(f)) {
			quiet++
			continue
		}
		alerts = append(alerts, adv)
		out[rk.source+"\x00"+adv] = Outcome{Kind: Vulnerable, Finding: f, Kernel: true}
	}
	var gaps []store.Gap
	if len(alerts) > 0 {
		gaps = append(gaps, store.Gap{Short: "Kernel vulnerabilities to check",
			Detail: fmt.Sprintf("Canonical's data has no entry for the kernel variant %s in %s for %s, which would be alerts "+
				"(CISA KEV, watchlist or EPSS at or above the alert threshold): to check, never counted as fixed",
				rk.source, release, names(alerts))})
	}
	if quiet > 0 && len(sr.rows) > 0 {
		cves := "CVEs"
		if quiet == 1 {
			cves = "CVE"
		}
		gaps = append(gaps, store.Gap{Short: "Kernel variant not in Canonical's data for some CVEs", Note: true,
			Detail: fmt.Sprintf("Canonical's data lists %d kernel %s in %s for other kernel variants, but not for %s, the running kernel's: "+
				"on this host unknown (not affected, or not checked: the data does not tell). None of them is in CISA KEV, "+
				"on the watchlist or at or above the EPSS alert threshold (those are to check)", quiet, cves, release, rk.source)})
	}
	return out, gaps
}
