package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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
//
// When the budget does not cover every container, which ones are left out
// must not depend on how the workers happen to be scheduled, or coverage
// would flip between runs. Collection therefore runs in three phases:
//  1. probe (parallel): os-release and the sizes of the dpkg files, from
//     metadata only;
//  2. admit (in order of container name, then ID): first fit against the
//     budget, with the file index if it fits, else packages only;
//  3. read (parallel): only what was admitted. The budget is still charged
//     while reading, as a hard bound should files grow in between.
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
	slices.SortStableFunc(containers, func(a, b model.Container) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	budget := c.Budget
	if budget <= 0 {
		budget = DefaultContainerBudget
	}

	probes := make([]probe, len(containers))
	forEach(len(containers), func(i int) { probes[i] = c.probe(ctx, containers[i]) })
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("container packages: %w", err)
	}
	overBudget := admit(probes, budget)

	res := &ContainerPkgsResult{
		Inventories: make(map[string]*model.ContainerInventory, len(containers)),
		Indexes:     map[string]*FileIndex{},
	}
	shared := &pkgReads{m: map[pkgReadKey]*pkgRead{}, budget: NewBudget(budget)}
	indexes := make([]*FileIndex, len(probes))
	forEach(len(probes), func(i int) {
		if probes[i].inv.Status == "" {
			indexes[i] = c.read(ctx, &probes[i], shared)
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("container packages: %w", err)
	}
	failed := 0
	for i, p := range probes {
		res.Inventories[p.ct.ID] = p.inv
		if indexes[i] != nil {
			res.Indexes[p.ct.ID] = indexes[i]
		}
		if p.inv.Status == model.StatusFailed {
			failed++
		}
	}
	if n := overBudget + int(shared.overBudget.Load()); n > 0 {
		run.Warnf("%d containers were not fully inventoried because the shared memory budget of %d MiB was used up (containers are admitted in name order); raise it with --container-budget-mib", n, budget>>20)
	}
	if failed > 0 {
		run.Warnf("packages of %d of %d containers could not be read; see each container's inventory.error", failed, len(containers))
	}
	return res, nil
}

// forEach runs fn(0..n-1) on containerWorkers goroutines.
func forEach(n int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, containerWorkers)
	for i := range n {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			fn(i)
		})
	}
	wg.Wait()
}

// probe is what phase 1 learns about one container. inv.Status is set once
// the container's outcome is decided without reading its packages.
type probe struct {
	ct    model.Container
	inv   *model.ContainerInventory
	size  dpkgSize
	key   pkgReadKey
	keyed bool // key is valid: the read can be shared with equal containers
	index bool // admitted with its file index
	ixErr error
}

func (c ContainerPkgsCollector) probe(ctx context.Context, ct model.Container) probe {
	p := probe{ct: ct, inv: &model.ContainerInventory{}}
	if ct.PID <= 0 {
		p.inv.Status, p.inv.Error = model.StatusSkipped, "container is not running; its packages can only be read while it runs"
		return p
	}
	if ctx.Err() != nil {
		p.inv.Status, p.inv.Error = model.StatusFailed, ctx.Err().Error()
		return p
	}
	fsys, closer, err := c.OpenRoot(ct.PID)
	if err != nil {
		p.inv.Status, p.inv.Error = model.StatusFailed, fmt.Sprintf("open container root: %v", err)
		return p
	}
	defer func() { _ = closer.Close() }()
	osr, err := ReadOSRelease(fsys)
	if err != nil {
		p.inv.Status, p.inv.Error = model.StatusUnsupported, "no os-release in the container; distribution unknown"
		return p
	}
	p.inv.OS = osr
	if !IsDebianLike(osr) {
		p.inv.Status, p.inv.Error = model.StatusUnsupported, fmt.Sprintf("distribution %q is not supported yet", osr.ID)
		return p
	}
	p.size = measureDpkg(fsys)
	if ct.ImageID != "" && p.size.statusFile != nil {
		p.key = pkgReadKey{imageID: ct.ImageID, size: p.size.statusFile.Size(), mtimeNS: p.size.statusFile.ModTime().UnixNano()}
		p.keyed = true
	}
	return p
}

// admit decides in order which containers are read, and whether with their
// file index, so that the same containers are left out on every run. It
// returns how many containers the budget did not fully cover.
func admit(probes []probe, budget int64) int {
	type decision struct {
		inv    *model.ContainerInventory
		index  bool
		ixErr  error
		budget bool // the budget did not cover it fully
	}
	seen := map[pkgReadKey]decision{}
	left, over := budget, 0
	exhausted := fmt.Errorf("%w (%d MiB for all containers of this run, admitted in name order)", ErrBudgetExhausted, budget>>20)
	for i := range probes {
		p := &probes[i]
		if p.inv.Status != "" {
			continue
		}
		if d, ok := seen[p.key]; p.keyed && ok {
			// Same image and dpkg database: shares the read, costs nothing.
			p.index, p.ixErr = d.index, d.ixErr
			p.inv.Status, p.inv.Error = d.inv.Status, d.inv.Error
			if d.budget {
				over++
			}
			continue
		}
		sz, before := p.size, over
		switch {
		case sz.status > containerLimits.status:
			// Would fail on its own limit; never read it.
			p.inv.Status, p.inv.Error = model.StatusFailed, fmt.Sprintf("%s is larger than %d bytes", dpkgStatusPath, containerLimits.status)
		case sz.status > left:
			p.inv.Status, p.inv.Error = model.StatusFailed, exhausted.Error()
			over++
		default:
			left -= sz.status
			switch {
			case sz.maxList > containerLimits.listFile:
				p.ixErr = fmt.Errorf("a .list file in %s is larger than %d bytes", dpkgInfoPath, containerLimits.listFile)
			case sz.lists > containerLimits.listTotal:
				p.ixErr = fmt.Errorf("%s: .list files larger than %d bytes in total", dpkgInfoPath, containerLimits.listTotal)
			case sz.lists > left:
				p.ixErr = exhausted
				over++
			default:
				left -= sz.lists
				p.index = true
			}
		}
		if p.keyed {
			seen[p.key] = decision{inv: p.inv, index: p.index, ixErr: p.ixErr, budget: over > before}
		}
	}
	return over
}

// read reads the packages admitted for p and completes p.inv.
func (c ContainerPkgsCollector) read(ctx context.Context, p *probe, shared *pkgReads) *FileIndex {
	inv := p.inv
	if ctx.Err() != nil {
		inv.Status, inv.Error = model.StatusFailed, ctx.Err().Error()
		return nil
	}
	fsys, closer, err := c.OpenRoot(p.ct.PID)
	if err != nil {
		inv.Status, inv.Error = model.StatusFailed, fmt.Sprintf("open container root: %v", err)
		return nil
	}
	defer func() { _ = closer.Close() }()
	read := shared.get(fsys, p)
	if errors.Is(read.err, ErrBudgetExhausted) || (p.index && errors.Is(read.ixErr, ErrBudgetExhausted)) {
		shared.overBudget.Add(1) // files grew after the probe
	}
	switch {
	case errors.Is(read.err, ErrNoDpkg):
		inv.Status, inv.Error = model.StatusUnsupported, "Debian-based container without a dpkg database"
		return nil
	case read.err != nil:
		inv.Status, inv.Error = model.StatusFailed, read.err.Error()
		return nil
	}
	inv.Status, inv.Packages = model.StatusOK, read.pkgs
	return read.ix
}

// dpkgSize is the size of a root's dpkg data, from metadata only.
type dpkgSize struct {
	statusFile fs.FileInfo // nil for status.d or without a status file
	status     int64       // the status file, or the files read from status.d
	lists      int64       // all .list files, plus one byte each for a missing final newline
	maxList    int64       // the largest .list file
}

// measureDpkg stats what readDpkg and buildFileIndex would read. Errors leave
// sizes at zero: the read itself then reports them, and reading nothing
// costs nothing.
func measureDpkg(fsys fs.FS) dpkgSize {
	var s dpkgSize
	if fi, err := rootfs.Stat(fsys, dpkgStatusPath); err == nil {
		s.statusFile, s.status = fi, fi.Size()
	} else if dir, err := rootfs.Resolve(fsys, dpkgStatusDPath); err == nil {
		entries, _ := fs.ReadDir(fsys, dir)
		for _, e := range entries {
			if e.IsDir() || strings.Contains(e.Name(), ".") { // as readStatusD
				continue
			}
			if fi, err := fs.Stat(fsys, path.Join(dir, e.Name())); err == nil {
				s.status += fi.Size()
			}
		}
	}
	if dir, err := rootfs.Resolve(fsys, dpkgInfoPath); err == nil {
		entries, _ := fs.ReadDir(fsys, dir)
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
				continue
			}
			// fs.Stat follows a symlink as the read will.
			if fi, err := fs.Stat(fsys, path.Join(dir, e.Name())); err == nil {
				s.lists += fi.Size() + 1
				s.maxList = max(s.maxList, fi.Size())
			}
		}
	}
	return s
}

// readPackages reads the dpkg database of one container root, and its file
// index if index is true (else ixErr says why not). What a failed read took
// from the budget is given back: its data is gone.
func readPackages(fsys fs.FS, budget *Budget, index bool, ixErr error) *pkgRead {
	pkgAcct := &account{budget: budget}
	pkgs, err := readDpkg(fsys, containerLimits, pkgAcct, nil)
	if err != nil {
		pkgAcct.refund()
		return &pkgRead{err: err}
	}
	if !index {
		return &pkgRead{pkgs: pkgs, ixErr: ixErr}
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
	overBudget atomic.Int64 // reads that failed on the budget although admitted
}

// get returns the packages of a container root, reading them at most once per
// key. Without a key (no image ID, or distroless status.d) every container is
// read on its own.
func (r *pkgReads) get(fsys fs.FS, p *probe) *pkgRead {
	if !p.keyed {
		return readPackages(fsys, r.budget, p.index, p.ixErr)
	}
	r.mu.Lock()
	e, ok := r.m[p.key]
	if !ok {
		e = &pkgRead{}
		r.m[p.key] = e
	}
	r.mu.Unlock()
	e.once.Do(func() {
		res := readPackages(fsys, r.budget, p.index, p.ixErr)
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
