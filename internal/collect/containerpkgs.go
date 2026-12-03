package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// containerRuntimes are the collectors containerpkgs takes containers from.
var containerRuntimes = []string{"containers.docker", "containers.podman"}

const containerWorkers = 8

// OpenProcRoot returns a function opening /proc/<pid>/root below procPath.
// Reading a running container's filesystem this way needs no image pull and
// works for Docker (overlay2 and containerd snapshotters), Podman and
// containerd alike. os.Root confines every access to the container root.
func OpenProcRoot(procPath string) func(pid int) (fs.FS, io.Closer, error) {
	return func(pid int) (fs.FS, io.Closer, error) {
		return rootfs.Open(filepath.Join(procPath, strconv.Itoa(pid), "root"))
	}
}

// ContainerPkgsCollector reads OS and packages of every running container.
// Container roots are not trusted: each is read within containerLimits, and
// all of them together within Budget bytes (DefaultContainerBudget if 0),
// shared by all workers of one run.
type ContainerPkgsCollector struct {
	OpenRoot func(pid int) (fs.FS, io.Closer, error)
	Budget   int64
}

// Name implements Collector.
func (ContainerPkgsCollector) Name() string { return "containerpkgs" }

// Deps implements Collector.
func (ContainerPkgsCollector) Deps() []string { return containerRuntimes }

// Collect implements Collector.
func (c ContainerPkgsCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	var containers []model.Container
	ran := false
	for _, rt := range containerRuntimes {
		if r, ok := DepResult[*ContainersResult](run, rt); ok {
			ran = true
			containers = append(containers, r.Containers...)
		}
	}
	if !ran {
		return nil, Skipped("no container runtime collector succeeded")
	}

	res := &ContainerPkgsResult{
		Inventories: make(map[string]*model.ContainerInventory, len(containers)),
		Indexes:     map[string]*FileIndex{},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, containerWorkers)
	budget := c.Budget
	if budget <= 0 {
		budget = DefaultContainerBudget
	}
	shared := &pkgReads{m: map[pkgReadKey]*pkgRead{}, budget: NewBudget(budget)}
	for _, ct := range containers {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			inv, ix := c.inspect(ctx, ct, shared)
			mu.Lock()
			defer mu.Unlock()
			res.Inventories[ct.ID] = inv
			if ix != nil {
				res.Indexes[ct.ID] = ix
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("container packages: %w", err)
	}
	failed := 0
	for _, inv := range res.Inventories {
		if inv.Status == model.StatusFailed {
			failed++
		}
	}
	if n := shared.overBudget.Load(); n > 0 {
		run.Warnf("%d containers were not fully inventoried because the shared memory budget of %d MiB was used up; raise it with --container-budget-mib", n, budget>>20)
	}
	if failed > 0 {
		run.Warnf("packages of %d of %d containers could not be read; see each container's inventory.error", failed, len(containers))
	}
	return res, nil
}

func (c ContainerPkgsCollector) inspect(ctx context.Context, ct model.Container, shared *pkgReads) (*model.ContainerInventory, *FileIndex) {
	if ct.PID <= 0 {
		return &model.ContainerInventory{Status: model.StatusSkipped, Error: "container is not running; its packages can only be read while it runs"}, nil
	}
	if ctx.Err() != nil {
		return &model.ContainerInventory{Status: model.StatusFailed, Error: ctx.Err().Error()}, nil
	}
	fsys, closer, err := c.OpenRoot(ct.PID)
	if err != nil {
		return &model.ContainerInventory{Status: model.StatusFailed, Error: fmt.Sprintf("open container root: %v", err)}, nil
	}
	defer func() { _ = closer.Close() }()

	osr, err := ReadOSRelease(fsys)
	if err != nil {
		return &model.ContainerInventory{Status: model.StatusUnsupported, Error: "no os-release in the container; distribution unknown"}, nil
	}
	inv := &model.ContainerInventory{OS: osr}
	if !IsDebianLike(osr) {
		inv.Status, inv.Error = model.StatusUnsupported, fmt.Sprintf("distribution %q is not supported yet", osr.ID)
		return inv, nil
	}
	read := shared.get(fsys, ct.ImageID)
	if errors.Is(read.err, ErrBudgetExhausted) || errors.Is(read.ixErr, ErrBudgetExhausted) {
		shared.overBudget.Add(1)
	}
	switch {
	case errors.Is(read.err, ErrNoDpkg):
		inv.Status, inv.Error = model.StatusUnsupported, "Debian-based container without a dpkg database"
		return inv, nil
	case read.err != nil:
		inv.Status, inv.Error = model.StatusFailed, read.err.Error()
		return inv, nil
	}
	inv.Status, inv.Packages = model.StatusOK, read.pkgs
	return inv, read.ix
}

// readPackages reads the dpkg database and file index of one container root.
// What a failed read took from the budget is given back: its data is gone.
func readPackages(fsys fs.FS, budget *Budget) *pkgRead {
	pkgAcct := &account{budget: budget}
	pkgs, err := readDpkg(fsys, containerLimits, pkgAcct, nil)
	if err != nil {
		pkgAcct.refund()
		return &pkgRead{err: err}
	}
	ixAcct := &account{budget: budget}
	ix, err := buildFileIndex(fsys, pkgs, containerLimits, ixAcct, nil)
	if err != nil {
		// e.g. distroless without .list files: packages known, file
		// ownership not (procmaps reports package_index "unavailable").
		ixAcct.refund()
		return &pkgRead{pkgs: pkgs, ixErr: err}
	}
	return &pkgRead{pkgs: pkgs, ix: ix}
}

// Containers started from the same image usually share an unchanged dpkg
// database. Reading it (and every .list file for the index) once per image
// instead of once per container is what keeps containerpkgs fast with many
// containers. The key includes size and mtime of the container's own
// /var/lib/dpkg/status, because a container can install or remove packages
// (dpkg rewrites the status file then); the image ID alone would hide that.
// The result is shared within one collect run only (ADR 0005) and treated as
// read-only by everyone who receives it.
type pkgReadKey struct {
	imageID string
	size    int64
	mtimeNS int64
}

type pkgRead struct {
	once  sync.Once
	pkgs  []model.Package
	ix    *FileIndex
	err   error // packages could not be read
	ixErr error // packages read, file index not
}

type pkgReads struct {
	mu         sync.Mutex
	m          map[pkgReadKey]*pkgRead
	budget     *Budget
	overBudget atomic.Int64 // containers that failed on the budget
}

// get returns the packages of a container root, reading them at most once per
// key. Without an image ID or a status file (distroless status.d) every
// container is read on its own.
func (r *pkgReads) get(fsys fs.FS, imageID string) *pkgRead {
	if imageID == "" {
		return readPackages(fsys, r.budget)
	}
	fi, err := rootfs.Stat(fsys, dpkgStatusPath)
	if err != nil {
		return readPackages(fsys, r.budget)
	}
	key := pkgReadKey{imageID: imageID, size: fi.Size(), mtimeNS: fi.ModTime().UnixNano()}
	r.mu.Lock()
	e, ok := r.m[key]
	if !ok {
		e = &pkgRead{}
		r.m[key] = e
	}
	r.mu.Unlock()
	e.once.Do(func() {
		res := readPackages(fsys, r.budget)
		e.pkgs, e.ix, e.err, e.ixErr = res.pkgs, res.ix, res.err, res.ixErr
	})
	return e
}

// ContainerPkgsResult holds per-container inventories and file indexes.
type ContainerPkgsResult struct {
	Inventories map[string]*model.ContainerInventory
	Indexes     map[string]*FileIndex // only containers with a readable dpkg file index
}

// Apply implements Result.
func (r *ContainerPkgsResult) Apply(s *model.Snapshot) {
	for i := range s.Containers {
		if inv, ok := r.Inventories[s.Containers[i].ID]; ok {
			s.Containers[i].Inventory = inv
		}
	}
}
