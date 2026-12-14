package match

import (
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Usage is what the latest snapshot says about the use of the host's
// packages: loaded by running processes outside containers (procmaps),
// and holding privileged programs (collector privileged). Whatever is not
// known stays unknown, so that "not in use" never lowers a priority on a
// guess (ADR 0010).
type Usage struct {
	procKnown   bool
	procUnknown string
	inUse       map[string][]string // package name -> units, process names or "other processes"
	kinds       map[string]string   // unit, process name or "other processes" -> store.User…
	privKnown   bool
	privUnknown string
	files       map[string][]string // package name -> privileged files
}

// Reasons when the use of packages is unknown.
const (
	useProcmapsFailed    = "use unknown (procmaps failed)"
	useProcmapsMissing   = "use unknown (procmaps not collected)"
	useProcmapsNoIndex   = "use unknown (host processes could not be mapped to packages)"
	usePrivilegedFailed  = "privileged programs unknown (collector privileged failed)"
	usePrivilegedMissing = "privileged programs unknown (collector privileged not collected)"
	otherProcesses       = "other processes"
)

// usageUnknown is the use when the snapshot tells nothing.
func usageUnknown() Usage {
	return Usage{procUnknown: useProcmapsMissing, privUnknown: usePrivilegedMissing}
}

// setProcesses indexes procmaps data of a successful run.
func (u *Usage) setProcesses(groups []model.ProcessGroup) {
	u.procKnown, u.procUnknown, u.inUse, u.kinds = true, "", map[string][]string{}, map[string]string{}
	for _, g := range groups {
		if g.Kind == model.WorkloadContainer {
			continue
		}
		if g.PackageIndex != "ok" {
			u.procKnown, u.procUnknown, u.inUse, u.kinds = false, useProcmapsNoIndex, nil, nil
			return
		}
		by, kind := otherProcesses, store.UserOther
		switch {
		case g.Kind == model.WorkloadUnit && g.Unit != "":
			by, kind = g.Unit, store.UserUnit
		case g.Kind == model.WorkloadOther && g.Command != "":
			by, kind = g.Command, store.UserProcess
		}
		u.kinds[by] = kind
		for _, p := range g.InUse {
			name, _, _ := strings.Cut(p.Package, ":")
			if name != "" && !slices.Contains(u.inUse[name], by) {
				u.inUse[name] = append(u.inUse[name], by)
			}
		}
	}
}

func (u *Usage) setPrivileged(files []model.PrivilegedFile) {
	u.privKnown, u.privUnknown, u.files = true, "", map[string][]string{}
	for _, f := range files {
		name, _, _ := strings.Cut(f.Package, ":")
		if name != "" && !slices.Contains(u.files[name], f.Path) {
			u.files[name] = append(u.files[name], f.Path)
		}
	}
}

// of returns the use of a source's installed binary packages.
func (u Usage) of(bins []store.Component) store.Usage {
	out := store.Usage{InUse: store.UsageUnknown, Privileged: store.UsageUnknown}
	if u.procKnown {
		out.InUse = store.UsageNo
		for _, b := range bins {
			for _, by := range u.inUse[b.Name] {
				if !slices.Contains(out.By, by) {
					out.By = append(out.By, by)
				}
			}
		}
		if len(out.By) > 0 {
			out.InUse = store.UsageYes
		}
		slices.Sort(out.By)
	} else {
		out.Unknown = append(out.Unknown, u.procUnknown)
	}
	if u.privKnown {
		out.Privileged = store.UsageNo
		for _, b := range bins {
			out.Files = append(out.Files, u.files[b.Name]...)
		}
		if len(out.Files) > 0 {
			out.Privileged = store.UsageYes
		}
		slices.Sort(out.Files)
		out.Files = slices.Compact(out.Files)
	} else {
		out.Unknown = append(out.Unknown, u.privUnknown)
	}
	return out
}

// users returns what uses each package, for the where search, and why
// that is unknown ("" when known: then a package without users is not in
// use by a running process outside containers).
func (u Usage) users() (store.PackageUsers, string) {
	if !u.procKnown {
		return store.PackageUsers{}, u.procUnknown
	}
	out := make(store.PackageUsers, len(u.inUse))
	for pkg, bys := range u.inUse {
		for _, by := range bys {
			out[pkg] = append(out[pkg], store.PackageUser{Name: by, Kind: u.kinds[by]})
		}
	}
	return out, ""
}

// kernelUsage: the running kernel is always in use.
func kernelUsage() store.Usage {
	return store.Usage{InUse: store.UsageYes, By: []string{store.UsageRunningKernel}, Privileged: store.UsageNo}
}
