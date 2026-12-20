package match

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Kernel findings compare the running kernel, not the newest installed one
// (ADR 0010). Verified 2026-12-07 against bookworm-security's Packages and
// Sources indices and Debian's kernel packaging (salsa kernel-team/linux,
// debian/rules.real):
//   - the tracker names the kernel as source linux, and linux-6.12 for the
//     6.12 kernel of bookworm; signed images are built from template
//     sources (linux-signed-amd64 6.1.192+3, linux-signed-6.12-amd64
//     6.12.118+1~deb12u1) that the tracker does not name;
//   - every image package, signed or not, and every meta package
//     (linux-image-amd64) has the linux version as its binary version
//     (6.1.192-3, 6.12.118-1~deb12u1);
//   - uname -v of a Debian kernel ends with "Debian <linux version> (<date>)"
//     (KBUILD_BUILD_VERSION_TIMESTAMP). Image names do not change with
//     every upload (linux-6.12 6.12.115-1~deb12u1 and -2~deb12u1 both
//     install 6.12.115+deb12-amd64), so only the build tells which upload
//     runs after an in-place upgrade.

// KernelInput is the host's kernel from its latest snapshot (collector
// kernel), with the installed images known.
type KernelInput struct {
	Running        string // uname -r
	Build          string // uname -v
	RunningPackage string // empty when the running kernel is not from a package
	Images         []model.KernelImage
	// Livepatches names the enabled live patches; none when empty or
	// unknown, which changes nothing: a live patch closes no finding.
	Livepatches []string
}

var (
	kernelSourceRE = regexp.MustCompile(`^linux(-[0-9]+\.[0-9]+)?$`)
	signedSourceRE = regexp.MustCompile(`^linux-signed(-[0-9]+\.[0-9]+)?-(amd64|arm64|i386)$`)
	// ubuntuSignedRE: Ubuntu's signed image sources, linux-signed and
	// linux-signed-<variant> (ubuntukernel.go). None ends with an
	// architecture (noble-updates and jammy-updates, 2026-12-20), so the
	// two patterns never take the same name.
	ubuntuSignedRE = regexp.MustCompile(`^linux-signed(-[a-z0-9][a-z0-9.+-]*)?$`)
	debianBuildRE  = regexp.MustCompile(`\bDebian (\S+) \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$`)
)

// AdvisorySource maps the source package dpkg records to the one the
// advisories name. Debian's tracker: linux-signed-<arch> to linux,
// linux-signed-<series>-<arch> to linux-<series>. Canonical's data:
// linux-signed to linux, linux-signed-<variant> to linux-<variant>
// (linux-signed-hwe-6.8 to linux-hwe-6.8, linux-signed-aws to linux-aws).
// Other sources are named as they are.
func AdvisorySource(src string) string {
	if m := signedSourceRE.FindStringSubmatch(src); m != nil {
		return "linux" + m[1]
	}
	if m := ubuntuSignedRE.FindStringSubmatch(src); m != nil {
		return "linux" + m[1]
	}
	return src
}

// kernelSource reports advisory sources of the kernel (linux, linux-6.12).
func kernelSource(src string) bool { return kernelSourceRE.MatchString(src) }

// debianBuildVersion returns the package version a Debian kernel was built
// from, or "" when the build string is not one of Debian's.
func debianBuildVersion(build string) string {
	if m := debianBuildRE.FindStringSubmatch(strings.TrimSpace(build)); m != nil {
		return m[1]
	}
	return ""
}

func isImage(name string) bool { return strings.HasPrefix(name, "linux-image-") }

// runningKernel is what the kernel advisories of a host are compared with.
type runningKernel struct {
	source  string // advisory source of the running kernel; "" when not matched
	version Version
	image   store.Component // the running image package, or the newest installed one
	// exact: version is the build of the running kernel. Otherwise it is an
	// image package version, which an in-place upgrade may have raised
	// above the running build: below a fix is certain, at or above is not.
	exact bool
	// unconfirmed is set when the running kernel is not from a package and
	// the newest installed image stands in for it.
	unconfirmed string
	gaps        []store.Gap
}

// proven: the latest scan shows which kernel runs (its build), so the
// findings of another kernel series may close.
func (rk runningKernel) proven() bool { return rk.source != "" && rk.exact && rk.unconfirmed == "" }

// series is "6.1" of "6.1.192-3".
func series(version string) string {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + "." + parts[1]
}

// kernelOf finds the running kernel and the gaps of kernel matching.
func kernelOf(in DebianInput, installed map[string][]store.Component) runningKernel {
	var sources []string
	byName := map[string]store.Component{}
	for src, comps := range installed {
		if !kernelSource(src) {
			continue
		}
		sources = append(sources, src)
		for _, c := range comps {
			byName[c.Name] = c
		}
	}
	if len(sources) == 0 {
		return runningKernel{}
	}
	slices.Sort(sources)
	k := in.Kernel
	if k == nil {
		return runningKernel{gaps: []store.Gap{{Short: "Kernel unknown: kernel not checked", Detail: in.KernelUnknown + ": kernel advisories are not matched"}}}
	}

	var rk runningKernel
	if k.RunningPackage == "" {
		for _, img := range k.Images { // newest first
			if c, ok := byName[img.Package]; ok {
				rk.image = c
				break
			}
		}
		if rk.image.Name == "" {
			return runningKernel{gaps: []store.Gap{{Short: "Kernel not from Debian: kernel not checked",
				Detail: fmt.Sprintf("running kernel %s is not from a Debian package (WSL, custom build): kernel advisories are not matched", k.Running)}}}
		}
		rk.unconfirmed = fmt.Sprintf("the running kernel %s"+unconfirmedKernel+"%s %s", k.Running, rk.image.Name, rk.image.Version)
		rk.gaps = append(rk.gaps, store.Gap{Short: "Kernel origin unclear: kernel findings unconfirmed",
			Detail: fmt.Sprintf("running kernel %s is not from a Debian package: kernel findings are unconfirmed", k.Running)})
	} else {
		c, ok := byName[k.RunningPackage]
		if !ok {
			return runningKernel{gaps: []store.Gap{{Short: "Kernel not from Debian: kernel not checked",
				Detail: fmt.Sprintf("running kernel %s (package %s) is not a Debian kernel package: kernel advisories are not matched", k.Running, k.RunningPackage)}}}
		}
		rk.image = c
		if b := debianBuildVersion(k.Build); b != "" {
			if v, ok := parseVersion(b); ok && series(b) == series(c.Version) {
				rk.version, rk.exact = Version{s: b, v: v}, true
			}
		}
		if !rk.exact {
			rk.gaps = append(rk.gaps, store.Gap{Short: "Kernel build unknown: fixed kernel findings stay open",
				Detail: fmt.Sprintf("build of the running kernel unknown (uname -v %q): compared by the version of %s, so no kernel finding closes",
					k.Build, c.Name)})
		}
	}
	rk.source = AdvisorySource(rk.image.SourceName)
	if !rk.exact {
		v, ok := parseVersion(rk.image.Version)
		if !ok {
			return runningKernel{gaps: []store.Gap{{Short: "Kernel version unreadable: kernel not checked",
				Detail: fmt.Sprintf("kernel image %s has an invalid version %q: kernel advisories are not matched", rk.image.Name, rk.image.Version)}}}
		}
		rk.version = Version{s: rk.image.Version, v: v}
	}
	for _, src := range sources {
		if src != rk.source && slices.ContainsFunc(installed[src], func(c store.Component) bool { return isImage(c.Name) }) {
			rk.gaps = append(rk.gaps, store.Gap{Short: "Installed kernel " + src + " not running: not checked",
				Detail: "kernel " + src + " is installed but not running: its advisories are not matched"})
		}
	}
	return rk
}

// noKernelPackage: the host has no package of a Debian kernel source, so
// nothing tells which kernel runs and how it was built.
const noKernelPackage = "No Debian kernel package: kernel not checked"

// run is the running kernel as the match state records it for the where
// search; why it was not matched in the words of the host's kernel gap
// (its Short).
func (rk runningKernel) run() store.KernelRun {
	if rk.source == "" {
		why := noKernelPackage
		if len(rk.gaps) > 0 {
			why = rk.gaps[0].Short
		}
		return store.KernelRun{Unknown: why}
	}
	return store.KernelRun{Source: rk.source, Version: rk.version.s, Exact: rk.exact, Image: rk.image.Name, Unconfirmed: rk.unconfirmed}
}

// KernelGaps says what limits kernel matching on the host.
func KernelGaps(in DebianInput) []store.Gap {
	return kernelOf(in, Installed(in.Components)).gaps
}

// evaluateKernel compares one advisory with the running kernel. ok is false
// when the outcome cannot be decided (at or above the fix by a package
// version only): existing findings then stay as they are.
func evaluateKernel(in DebianInput, a store.DebianAdvisory, rk runningKernel, installed map[string][]store.Component, global []string) (Outcome, bool) {
	f, fixed, notAffected := trackerFinding(in, a)
	if notAffected {
		return Outcome{Kind: NotAffected, Kernel: true}, true
	}
	if fixed != nil && !less(rk.version.v, fixed.v) {
		if rk.exact && rk.unconfirmed == "" {
			return Outcome{Kind: Fixed, FixedVersion: a.FixedVersion, Kernel: true}, true
		}
		return Outcome{}, false
	}
	if f.Unconfirmed == "" {
		f.Unconfirmed = rk.unconfirmed
	}
	f.Installed = rk.version.s
	fb := store.FindingBinary{Name: rk.image.Name, Arch: rk.image.Arch, Version: rk.image.Version, SourceVersion: rk.version.s}
	if in.Apt != nil {
		fb.Candidate = in.Apt.candidate(rk.image.Name, rk.image.Arch, rk.image.Version)
	}
	f.Binaries = []store.FindingBinary{fb}
	f.State = store.FindingAffected
	if fixed != nil {
		var upgrade *store.FindingBinary
		if in.Distro.Ubuntu() {
			f.State, f.Reasons, f.Reboot, upgrade = ubuntuKernelFixState(in, rk, a, *fixed, installed, global)
		} else {
			f.State, f.Reasons, f.Reboot, upgrade = kernelFixState(in, rk, installed[rk.source], *fixed, global)
		}
		if upgrade != nil && upgrade.Name != fb.Name {
			f.Binaries = append(f.Binaries, *upgrade)
		}
		if a.ProOnly && f.State == store.FindingFixPublished {
			f.Reasons = append([]string{proOnlyReason(in)}, f.Reasons...)
		}
	}
	if in.Distro.Ubuntu() {
		f.TrackerStatus = ""
	}
	return Outcome{Kind: Vulnerable, Finding: f, Kernel: true}, true
}

// kernelFixState decides how a kernel fix reaches the running kernel
// (ADR 0010): an installed image has it (reboot), apt offers it (upgrade,
// then reboot), or not yet. reboot: the fix is installed and only a reboot
// is missing. upgrade: the installed package whose apt candidate brings
// the fix, usually the meta package (linux-image-amd64), since a fix comes
// as a new image package (a new ABI), not as an upgrade of the running one.
func kernelFixState(in DebianInput, rk runningKernel, comps []store.Component, fixed Version, global []string) (state string, reasons []string, reboot bool, upgrade *store.FindingBinary) {
	byName := make(map[string]store.Component, len(comps))
	for _, c := range comps {
		byName[c.Name] = c
	}
	for _, img := range in.Kernel.Images { // newest first
		if _, ours := byName[img.Package]; !ours {
			continue
		}
		if v, ok := parseVersion(img.Version); ok && !less(v, fixed.v) {
			return store.FindingFixAvailable, []string{fmt.Sprintf("fixed kernel %s (%s) installed, not running: reboot needed", img.Release, img.Version)}, true, nil
		}
	}
	if in.Apt == nil {
		return store.FindingFixPublished, []string{in.AptUnknown}, false, nil
	}
	// Image and meta packages (linux-image-amd64) have the linux version
	// as their binary version; the meta package's candidate is the newest
	// kernel apt would install.
	var best *Version
	var bestComp store.Component
	for _, c := range comps {
		if !isImage(c.Name) {
			continue
		}
		cand := in.Apt.candidate(c.Name, c.Arch, c.Version)
		if v, ok := parseVersion(cand); ok && (best == nil || less(best.v, v)) {
			best, bestComp = &Version{s: cand, v: v}, c
		}
	}
	bestName := bestComp.Name
	if best != nil && !less(best.v, fixed.v) {
		return store.FindingFixAvailable, []string{fmt.Sprintf("%s %s in the configured package sources; reboot needed after the upgrade", bestName, best.s)}, false,
			&store.FindingBinary{Name: bestComp.Name, Arch: bestComp.Arch, Version: bestComp.Version, SourceVersion: bestComp.SourceVersion, Candidate: best.s}
	}
	reasons = slices.Clone(global)
	if u := in.Apt.Unreadable(); u != "" {
		return store.FindingFixPublished, append(reasons, "apt candidate unknown: "+u), false, nil
	}
	if best == nil {
		reasons = append(reasons, "no kernel image of "+rk.source+" in the configured package sources (no meta package such as linux-image-amd64 installed?)")
	} else {
		reasons = append(reasons, fmt.Sprintf("the configured package sources offer %s %s at most (%s), older than the fix", rk.source, best.s, bestName))
	}
	return store.FindingFixPublished, reasons, false, nil
}

// KernelSource reports whether an advisory source is the kernel's (linux,
// linux-6.12): only the running kernel's source is matched.
func KernelSource(src string) bool { return kernelSource(src) }
