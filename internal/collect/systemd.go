package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// SystemdUnit is one row of org.freedesktop.systemd1.Manager.ListUnits
// (D-Bus signature a(ssssssouso): name, description, load state, active
// state, sub state, followed, object path, job id, job type, job path).
type SystemdUnit struct {
	Name, Description, LoadState, ActiveState, SubState string
}

// SystemdUnitDetails are the per-unit properties the collector reads:
// Unit.FragmentPath, Service.ExecStart (a(sasbttttuii); only element 0, the
// executable path, is kept — never the arguments), Service.MainPID and
// Timer.Unit.
type SystemdUnitDetails struct {
	FragmentPath string
	ExecPaths    []string
	MainPID      int
	Triggers     string
}

// SystemdBus is the subset of the systemd D-Bus API the collector needs.
type SystemdBus interface {
	ListUnits(ctx context.Context) ([]SystemdUnit, error)
	UnitDetails(ctx context.Context, u SystemdUnit) (SystemdUnitDetails, error)
	Close()
}

// SystemdCollector lists services and timers via D-Bus and maps them to
// their owning packages.
type SystemdCollector struct {
	Root    fs.FS
	Connect func(ctx context.Context) (SystemdBus, error)
}

// Name implements Collector.
func (SystemdCollector) Name() string { return "systemd" }

// Deps implements Collector.
func (SystemdCollector) Deps() []string { return []string{"dpkgfiles"} }

const systemdDetailWorkers = 8

// Collect implements Collector.
func (c SystemdCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	// sd_booted(3): systemd is the running init system iff /run/systemd/system exists.
	if !rootfs.Exists(c.Root, "/run/systemd/system") {
		return nil, Unsupported("systemd is not the running init system (no /run/systemd/system)")
	}
	if c.Connect == nil {
		return nil, errors.New("no D-Bus connector configured")
	}
	bus, err := c.Connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect to systemd over D-Bus: %w", err)
	}
	defer bus.Close()

	all, err := bus.ListUnits(ctx)
	if err != nil {
		return nil, fmt.Errorf("list units: %w", err)
	}
	var units []SystemdUnit
	for _, u := range all {
		typ := unitType(u.Name)
		if (typ == "service" || typ == "timer") && u.LoadState != "not-found" {
			units = append(units, u)
		}
	}

	ix := (*FileIndex)(nil)
	if f, ok := DepResult[*DpkgFilesResult](run, "dpkgfiles"); ok {
		ix = f.Index
	} else {
		run.Warnf("package mapping unavailable: dpkg file index did not succeed")
	}

	out := make([]model.Unit, len(units))
	var wg sync.WaitGroup
	sem := make(chan struct{}, systemdDetailWorkers)
	var failedMu sync.Mutex
	var failed []string
	for i, u := range units {
		out[i] = model.Unit{
			Name: u.Name, Type: unitType(u.Name), Description: u.Description,
			LoadState: u.LoadState, ActiveState: u.ActiveState, SubState: u.SubState,
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			d, err := bus.UnitDetails(ctx, u)
			if err != nil {
				failedMu.Lock()
				failed = append(failed, u.Name)
				failedMu.Unlock()
				return
			}
			c.fill(&out[i], d, ix)
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("systemd: %w", err)
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		run.Warnf("properties of %d units could not be read: %s", len(failed), strings.Join(failed, ", "))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return systemdResult(out), nil
}

func (c SystemdCollector) fill(u *model.Unit, d SystemdUnitDetails, ix *FileIndex) {
	u.FragmentPath = d.FragmentPath
	u.ExecPaths = d.ExecPaths
	u.MainPID = d.MainPID
	u.Triggers = d.Triggers
	if ix == nil {
		return
	}
	for _, p := range d.ExecPaths {
		if owner, ok := c.ownerOf(ix, p); ok {
			u.Package = owner
			break
		}
	}
	if d.FragmentPath != "" {
		u.UnitFilePackage, _ = c.ownerOf(ix, d.FragmentPath)
	}
}

// ownerOf looks up p as written and, failing that, with symlinks resolved
// inside the root (e.g. /usr/bin/java -> /etc/alternatives/java -> JDK binary).
func (c SystemdCollector) ownerOf(ix *FileIndex, p string) (string, bool) {
	if owner, ok := ix.Owner(p); ok {
		return owner, true
	}
	resolved, err := rootfs.Resolve(c.Root, p)
	if err != nil {
		return "", false
	}
	return ix.Owner("/" + resolved)
}

func unitType(name string) string {
	ext := path.Ext(name)
	return strings.TrimPrefix(ext, ".")
}

type systemdResult []model.Unit

func (r systemdResult) Apply(s *model.Snapshot) { s.Units = []model.Unit(r) }
