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
type ContainerPkgsCollector struct {
	OpenRoot func(pid int) (fs.FS, io.Closer, error)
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
	for _, ct := range containers {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			inv, ix := c.inspect(ctx, ct)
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
	if failed > 0 {
		run.Warnf("packages of %d of %d containers could not be read; see each container's inventory.error", failed, len(containers))
	}
	return res, nil
}

func (c ContainerPkgsCollector) inspect(ctx context.Context, ct model.Container) (*model.ContainerInventory, *FileIndex) {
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
	pkgs, err := ReadDpkg(fsys, nil)
	switch {
	case errors.Is(err, ErrNoDpkg):
		inv.Status, inv.Error = model.StatusUnsupported, "Debian-based container without a dpkg database"
		return inv, nil
	case err != nil:
		inv.Status, inv.Error = model.StatusFailed, err.Error()
		return inv, nil
	}
	inv.Status, inv.Packages = model.StatusOK, pkgs
	ix, err := BuildFileIndex(fsys, pkgs, nil)
	if err != nil {
		ix = nil // e.g. distroless without .list files: packages known, file ownership not
	}
	return inv, ix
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
