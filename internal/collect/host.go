package collect

import (
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// HostCollector records host identity: hostname, machine-id, boot id and
// architecture. machine-id is collected but never assumed to be unique
// (cloned VMs frequently share it); see docs/ARCHITECTURE.md §4.4.
type HostCollector struct {
	Root fs.FS // host filesystem root
	Proc fs.FS // /proc
	// Machine returns the kernel machine architecture (uname -m).
	Machine func() (string, error)
}

// Name implements Collector.
func (HostCollector) Name() string { return "host" }

// Deps implements Collector.
func (HostCollector) Deps() []string { return nil }

// Collect implements Collector.
func (c HostCollector) Collect(_ context.Context, run *Run) (Result, error) {
	var h hostResult
	read := func(fsys fs.FS, paths ...string) (string, error) {
		var firstErr error
		for _, p := range paths {
			b, err := rootfs.ReadFile(fsys, p, 4096)
			if err == nil {
				return strings.TrimSpace(string(b)), nil
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return "", firstErr
	}
	var errs []error
	var err error
	if h.hostname, err = read(c.Proc, "/sys/kernel/hostname"); err != nil {
		errs = append(errs, err)
		run.Warnf("hostname unavailable: %v", err)
	}
	if h.bootID, err = read(c.Proc, "/sys/kernel/random/boot_id"); err != nil {
		run.Warnf("boot id unavailable: %v", err)
	}
	h.machineID, err = read(c.Root, "/etc/machine-id", "/var/lib/dbus/machine-id")
	switch {
	case err != nil:
		run.Warnf("machine-id unavailable: %v", err)
	case h.machineID == "" || h.machineID == "uninitialized":
		run.Warnf("machine-id is not initialised")
		h.machineID = ""
	}
	if c.Machine != nil {
		if h.arch, err = c.Machine(); err != nil {
			errs = append(errs, err)
			run.Warnf("architecture unavailable: %v", err)
		}
	}
	if h.hostname == "" && h.machineID == "" && h.arch == "" {
		return nil, errors.Join(append([]error{errors.New("no host identity could be read")}, errs...)...)
	}
	return h, nil
}

type hostResult struct {
	hostname, machineID, bootID, arch string
}

func (r hostResult) Apply(s *model.Snapshot) {
	h := ensureHost(s)
	h.Hostname, h.MachineID, h.BootID, h.Arch = r.hostname, r.machineID, r.bootID, r.arch
}
