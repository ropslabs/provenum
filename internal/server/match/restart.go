package match

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
	"github.com/ropslabs/provenum/internal/server/upgradelog"
)

// Reasons when the latest procmaps data cannot tell what still runs
// replaced files (ADR 0010). A fixed finding then closes as remediated
// with the reason added.
const (
	RestartUnknown      = "restart state unknown (procmaps failed)"
	restartNotCollected = "restart state unknown (procmaps not collected)"
	restartIndexMissing = "restart state unknown (host processes could not be mapped to packages)"
)

// Restart is what still runs replaced package files on a host, from the
// latest snapshot's procmaps: by binary package name, the systemd units
// or processes ("comm (pid N)") that map deleted files of it.
type Restart struct {
	// Unknown says why it cannot be told; "" when it can.
	Unknown  string
	groups   []model.ProcessGroup
	targets  map[string][]string
	packages map[string][]string // target -> name:arch of its replaced files
	// log is the snapshot's upgrade history (dpkglog).
	log upgradelog.Log
	// loadedUnknown: by name:arch, why the version loaded is not known
	// (setLoaded).
	loadedUnknown map[string]string
}

// NewRestart indexes the host's process groups. Container groups are left
// out: their files belong to the container, not to the host's packages.
func NewRestart(groups []model.ProcessGroup) Restart {
	r := Restart{groups: groups, targets: map[string][]string{}, packages: map[string][]string{}}
	for _, g := range groups {
		if g.Kind == model.WorkloadContainer {
			continue
		}
		if g.PackageIndex != "ok" {
			// Deleted files cannot be attributed to packages.
			return Restart{Unknown: restartIndexMissing}
		}
		for _, p := range g.RestartNeeded {
			target := g.Unit
			if g.Kind != model.WorkloadUnit || target == "" {
				target = p.Comm + " (pid " + strconv.Itoa(p.PID) + ")"
			}
			for _, d := range p.DeletedFiles {
				name, _, _ := strings.Cut(d.Package, ":")
				if name == "" {
					continue
				}
				if !slices.Contains(r.targets[name], target) {
					r.targets[name] = append(r.targets[name], target)
				}
				if !slices.Contains(r.packages[target], d.Package) {
					r.packages[target] = append(r.packages[target], d.Package)
				}
			}
		}
	}
	return r
}

// of returns, sorted, what still runs replaced files of the given binary
// packages (all of one source).
func (r Restart) of(bins []store.Component) []string {
	var out []string
	for _, b := range bins {
		for _, t := range r.targets[b.Name] {
			if !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	slices.Sort(out)
	return out
}

// setLoaded records which replaced packages have no version kept for a
// restart (rows) that dpkg's log could tell either: what their processes
// loaded is not known, so the security relevance of their restart is not
// (ADR 0010). A package whose log entry is a reinstall of the installed
// version is known: nothing replaced it with another version.
func (r *Restart) setLoaded(rows map[string]store.LoadedVersion, components map[string]store.Component) {
	if r.Unknown != "" {
		return
	}
	r.loadedUnknown = map[string]string{}
	for ref, l := range upgradelog.FromLog(r.groups, r.log, func(ref string) (upgradelog.Installed, bool) {
		c, ok := components[ref]
		return upgradelog.Installed{Version: c.Version, SourceVersion: c.SourceVersion}, ok
	}) {
		if _, kept := rows[ref]; !kept && l.Unknown != "" {
			r.loadedUnknown[ref] = l.Unknown
		}
	}
}

// pending lists every target with the packages whose replaced files it
// still maps, sorted by target.
func (r Restart) pending() []store.PendingRestart {
	out := make([]store.PendingRestart, 0, len(r.packages))
	for t, pkgs := range r.packages {
		p := slices.Clone(pkgs)
		slices.Sort(p)
		pr := store.PendingRestart{Target: t, Packages: p}
		for _, pkg := range p {
			if why, ok := r.loadedUnknown[pkg]; ok {
				pr.Unknown = append(pr.Unknown, store.UnknownLoaded{Package: pkg, Reason: why})
			}
		}
		out = append(out, pr)
	}
	slices.SortFunc(out, func(a, b store.PendingRestart) int { return strings.Compare(a.Target, b.Target) })
	if len(out) == 0 {
		return nil
	}
	return out
}
