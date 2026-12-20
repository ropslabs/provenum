package ingest

import (
	"maps"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// loaded keeps the host's versions kept for a restart (ADR 0013 amendment):
// per binary package, the oldest version whose replaced files a running
// host process still maps. It compares with the packages before this
// snapshot: the changes are written after planning.
//
//   - A row starts when the snapshot shows a new version of a package whose
//     replaced files a host process maps; it keeps the version stored before.
//   - A newer version installed while the row exists does not replace it:
//     with u1 → u2 → u3 and a service running since u1 the row stays u1.
//   - It goes when no host process maps replaced files of the package any
//     more (restarted), when the package is removed, or when the version
//     kept is installed again. Which old version a process loaded is not
//     known: while any host process maps replaced files, the oldest stays
//     (A since u1 restarted, B since u2 still running: u1).
//   - While procmaps cannot tell (failed, not collected, host processes not
//     mapped to packages), rows stay and a new version starts one: unknown
//     is not absent. The matcher then closes as before, with the restart
//     state unknown.
//   - The host's first package list starts none: the version before is
//     unknown (a known gap, ROADMAP M3b).
func (p *planner) loaded() error {
	prev, err := p.inv.Loaded()
	if err != nil {
		return err
	}
	cur := p.before
	if cur == nil {
		if len(prev) == 0 {
			return nil // the package list did not change, and nothing is kept
		}
		if cur, err = p.inv.Components(0); err != nil {
			return err
		}
	}
	next, dpkg := cur, p.before != nil
	if dpkg {
		next = make(map[string]store.Component, len(p.snap.Packages))
		for _, pkg := range p.snap.Packages {
			c := store.Component{Name: pkg.Name, Arch: pkg.Arch, Version: pkg.Version, SourceName: pkg.SourceName,
				SourceVersion: pkg.SourceVersion, Status: pkg.Status}
			next[c.Ref()] = c
		}
	}
	mapped, known := p.stillMapped()
	out := map[string]store.LoadedVersion{}
	for ref, c := range next {
		l, ok := prev[ref]
		if old, had := cur[ref]; !ok && dpkg && had && filesOnDisk(old.Status) &&
			(old.Version != c.Version || old.SourceVersion != c.SourceVersion) {
			l, ok = store.LoadedVersion{Name: old.Name, Arch: old.Arch, Version: old.Version, SourceName: old.SourceName,
				SourceVersion: old.SourceVersion, ReplacedAt: p.observed}, true
		}
		switch {
		case !ok:
		case l.Version == c.Version && l.SourceVersion == c.SourceVersion:
			// The kept version is installed again: nothing is replaced.
		case known && !mapped[c.Name]:
			// Restarted: no host process maps replaced files of it.
		default:
			out[ref] = l
		}
	}
	if maps.Equal(prev, out) {
		return nil
	}
	list := slices.Collect(maps.Values(out))
	slices.SortFunc(list, func(a, b store.LoadedVersion) int { return strings.Compare(a.Ref(), b.Ref()) })
	p.ch.Loaded = &list
	return nil
}

// stillMapped returns the binary packages whose deleted files a host
// process maps, by name as procmaps attributes them (match.NewRestart
// does the same); known is false when procmaps cannot tell. Processes in
// containers map the container's files, not the host's packages.
func (p *planner) stillMapped() (mapped map[string]bool, known bool) {
	if !p.ok(colProcmaps) {
		return nil, false
	}
	mapped = map[string]bool{}
	for _, g := range p.snap.Processes {
		if g.Kind == model.WorkloadContainer {
			continue
		}
		if g.PackageIndex != "ok" {
			return nil, false
		}
		for _, r := range g.RestartNeeded {
			for _, d := range r.DeletedFiles {
				if name, _, _ := strings.Cut(d.Package, ":"); name != "" {
					mapped[name] = true
				}
			}
		}
	}
	return mapped, true
}

// filesOnDisk reports dpkg states whose files are on disk; a package in
// config-files or not-installed had none loaded.
func filesOnDisk(status string) bool {
	return status != "config-files" && status != "not-installed"
}
