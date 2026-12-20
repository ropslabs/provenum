package match

import (
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// lifecycle is what the transitions of one asset scope depend on.
type lifecycle struct {
	now       time.Time
	ecosystem string
	release   string
	distro    Distro
	// dpkgOK: the latest dpkg run succeeded, so the components are what is
	// installed now. Only then may a finding close because of the host
	// (remediated, package_removed): unknown is not absent (principle 8).
	dpkgOK    bool
	installed map[string][]store.Component // by source, Debian's packages only
	// notDebian: sources none of whose installed packages is from Debian,
	// with the reason (origin.go). Their open findings close.
	notDebian map[string]string
	outcomes  map[string]Outcome // by source\x00advisory
	// listed: the current feed data has a row for the source and advisory.
	listed func(source, advisory string) bool
	// runningKernel is the advisory source of the running kernel when the
	// latest scan proves it (its build); "" otherwise.
	runningKernel string
	// kernel reports advisory sources of the kernel (DebianInput.kernelSource).
	kernel func(string) bool
	// dropped: open findings (source\x00advisory) without an outcome that
	// close as advisory_removed, with the reason (reasonNoLongerAlert).
	dropped map[string]string
	// frozen: the release is missing from the tracker and its last good
	// data is used (ADR 0011). An advisory missing from it closes nothing;
	// what the host shows (a fix installed, a package removed) still does.
	frozen bool
	// restart is what still runs replaced files, from the latest procmaps.
	restart Restart
	usage   Usage
}

// plan returns the findings to write: new ones, changed ones, closed ones
// and reopened ones. Findings of other ecosystems are handled by the caller.
func (l lifecycle) plan(existing []store.Finding) []store.Finding {
	var out []store.Finding
	seen := map[string]bool{}
	for _, f := range existing {
		if f.Ecosystem != l.ecosystem {
			continue
		}
		key := f.Source + "\x00" + f.Advisory
		seen[key] = true
		if next, ok := l.next(f, key); ok {
			out = append(out, next)
		}
	}
	keys := make([]string, 0, len(l.outcomes))
	for k, o := range l.outcomes {
		if (o.Kind == Vulnerable || o.Loaded != nil) && !seen[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		o := l.outcomes[k]
		f := o.Finding
		if o.Kind != Vulnerable {
			var ok bool
			if f, ok = l.stillLoaded(*o.Loaded, o.FixedVersion); !ok {
				continue
			}
		}
		f.OpenedAt, f.UpdatedAt = l.now, l.now
		out = append(out, f)
	}
	return out
}

// next returns the new version of an existing finding, if it changes.
func (l lifecycle) next(f store.Finding, key string) (store.Finding, bool) {
	o, hasOutcome := l.outcomes[key]
	if hasOutcome && o.Kind == Vulnerable {
		n := o.Finding
		n.ID, n.HostID, n.Scope, n.OpenedAt = f.ID, f.HostID, f.Scope, f.OpenedAt
		if !store.FindingOpen(f.State) {
			n.OpenedAt = l.now // reopened: the advisory is back, or the package
		}
		if same(f, n) {
			return f, false
		}
		n.UpdatedAt = l.now
		return n, true
	}
	if hasOutcome && o.Loaded != nil {
		// Open at the version kept for a restart: open, or reopened, while
		// a process still maps the replaced files.
		base := *o.Loaded
		base.ID, base.HostID, base.Scope, base.OpenedAt = f.ID, f.HostID, f.Scope, f.OpenedAt
		if n, ok := l.stillLoaded(base, o.FixedVersion); ok {
			if !store.FindingOpen(f.State) {
				n.OpenedAt = l.now
			}
			if same(f, n) {
				return f, false
			}
			n.UpdatedAt = l.now
			return n, true
		}
	}
	if !store.FindingOpen(f.State) {
		return f, false
	}
	var state, reason string
	switch {
	case l.runningKernel != "" && l.isKernel(f.Source) && f.Source != l.runningKernel && l.dpkgOK:
		// Another kernel series runs now (linux → linux-6.12): the old
		// series' advisories no longer apply. Not a fix.
		state, reason = store.FindingPackageRemoved, "running kernel moved to "+l.runningKernel
	case hasOutcome && o.Kind == Fixed:
		if !l.dpkgOK {
			return f, false
		}
		if o.Kernel {
			return closeFinding(f, store.FindingRemediated, "fixed version "+o.FixedVersion+" or newer running", l.now), true
		}
		installed := "fixed version " + o.FixedVersion + " or newer installed"
		if l.restart.Unknown != "" {
			// Closed as the host shows the fix; whether old code still runs
			// is not known (ADR 0010).
			n := closeFinding(f, store.FindingRemediated, installed, l.now)
			n.Reasons = append(n.Reasons, l.restart.Unknown)
			return n, true
		}
		if n, ok := l.stillLoaded(f, o.FixedVersion); ok {
			// Fixed on disk, old code still loaded: open until restarted.
			// Without a version kept for a restart (data from before
			// loaded_versions), only findings that were open stay open.
			if same(f, n) {
				return f, false
			}
			n.UpdatedAt = l.now
			return n, true
		}
		state, reason = store.FindingRemediated, installed
	case hasOutcome && o.Kind == NotAffected:
		// Its own reason, so it is told apart from a withdrawn advisory.
		state, reason = store.FindingAdvisoryRemoved, ReasonNotAffected
	case l.notDebian[f.Source] != "":
		if !l.dpkgOK {
			return f, false
		}
		state, reason = store.FindingPackageRemoved, l.notDebian[f.Source]
	case len(l.installed[f.Source]) == 0:
		if !l.dpkgOK {
			return f, false
		}
		state, reason = store.FindingPackageRemoved, "no binary package of "+f.Source+" is installed any more"
	case l.dropped[key] != "":
		state, reason = store.FindingAdvisoryRemoved, l.dropped[key]
	case !l.listed(f.Source, f.Advisory):
		if l.frozen {
			return f, false
		}
		state, reason = store.FindingAdvisoryRemoved, "advisory "+f.Advisory+" no longer listed for "+f.Source+" in "+l.release+" by "+l.distro.DataName()
	default:
		// Listed and installed, but no outcome: a source that is not
		// matched (the kernel). Leave it as it is.
		return f, false
	}
	return closeFinding(f, state, reason, l.now), true
}

// stillLoaded returns f as a finding whose fix is installed while old code
// still runs (ADR 0010): fix_available with "restart needed" and what to
// restart. ok is false unless the latest procmaps shows a host process
// that maps replaced files of the source, or while the latest package list
// is not current (a failed dpkg changes nothing).
func (l lifecycle) stillLoaded(f store.Finding, fixedVersion string) (store.Finding, bool) {
	if !l.dpkgOK || l.restart.Unknown != "" {
		return f, false
	}
	targets := l.restart.of(l.installed[f.Source])
	if len(targets) == 0 {
		return f, false
	}
	n := f
	n.State, n.Restart, n.Reboot, n.ClosedAt = store.FindingFixAvailable, targets, false, time.Time{}
	n.Reasons = []string{"fixed version " + fixedVersion + " or newer installed; restart needed: " + names(targets)}
	n.Installed, n.Binaries = installedNow(l.installed[f.Source])
	n.Usage = l.usage.of(l.installed[f.Source])
	n.Usage.InUse, n.Usage.By = store.UsageYes, targets // what maps the old files uses it
	return n, true
}

// isKernel reports advisory sources of the kernel; Debian's by name when
// no predicate is set.
func (l lifecycle) isKernel(src string) bool {
	if l.kernel == nil {
		return kernelSource(src)
	}
	return l.kernel(src)
}

// installedNow describes what is installed of a source now: its lowest
// source version and its binary packages.
func installedNow(bins []store.Component) (string, []store.FindingBinary) {
	var lowest *Version
	out := make([]store.FindingBinary, 0, len(bins))
	for _, b := range bins {
		out = append(out, store.FindingBinary{Name: b.Name, Arch: b.Arch, Version: b.Version, SourceVersion: b.SourceVersion})
		if v, ok := parseVersion(b.SourceVersion); ok && (lowest == nil || less(v, lowest.v)) {
			lowest = &Version{s: b.SourceVersion, v: v}
		}
	}
	slices.SortFunc(out, func(a, b store.FindingBinary) int { return strings.Compare(a.Name+":"+a.Arch, b.Name+":"+b.Arch) })
	if lowest == nil {
		return "", out
	}
	return lowest.s, out
}

// ReasonNotAffected closes a finding as advisory_removed when the tracker
// now lists the release as not affected (fixed version 0).
const ReasonNotAffected = "tracker: release not affected"

// reasonUpgraded closes the findings of an earlier release of the host as
// package_removed, e.g. "host upgraded bookworm → trixie".
func reasonUpgraded(from, to string) string {
	fromDistro, fromRelease, _ := strings.Cut(from, ":")
	toDistro, toRelease, _ := strings.Cut(to, ":")
	if fromDistro == toDistro && fromRelease != "" && toRelease != "" {
		from, to = fromRelease, toRelease
	}
	return "host upgraded " + from + " → " + to
}

func closeFinding(f store.Finding, state, reason string, now time.Time) store.Finding {
	f.State, f.Reasons, f.UpdatedAt, f.ClosedAt = state, []string{reason}, now, now
	f.Restart, f.Reboot, f.Usage = nil, false, store.Usage{}
	return f
}

// same reports whether two findings have the same content (IDs and times
// aside).
func same(a, b store.Finding) bool {
	return a.State == b.State && slices.Equal(a.Reasons, b.Reasons) && a.Unconfirmed == b.Unconfirmed &&
		a.Installed == b.Installed && a.FixedVersion == b.FixedVersion && slices.Equal(a.Binaries, b.Binaries) &&
		slices.Equal(a.Restart, b.Restart) && a.Reboot == b.Reboot && sameUsage(a.Usage, b.Usage) &&
		a.TrackerStatus == b.TrackerStatus && a.Urgency == b.Urgency && a.NoDSA == b.NoDSA &&
		a.NoDSAReason == b.NoDSAReason && a.OpenedAt.Equal(b.OpenedAt) && a.ClosedAt.Equal(b.ClosedAt)
}

func sameUsage(a, b store.Usage) bool {
	return a.InUse == b.InUse && slices.Equal(a.By, b.By) && a.Privileged == b.Privileged &&
		slices.Equal(a.Files, b.Files) && slices.Equal(a.Unknown, b.Unknown)
}
