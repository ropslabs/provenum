package collect

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// Kernel facts:
//   - running release: /proc/sys/kernel/osrelease (same as uname -r)
//   - installed images: packages owning /boot/vmlinuz-<release> (covers
//     signed, unsigned and differently named image packages; meta packages
//     such as linux-image-amd64 own no image and are ignored)
//   - reboot-required: /run/reboot-required and .pkgs, written by Ubuntu's
//     update-notifier and Debian's unattended-upgrades / needrestart hooks
const (
	vmlinuzPrefix          = "/boot/vmlinuz-"
	rebootRequiredPath     = "/run/reboot-required"
	rebootRequiredPkgsPath = "/run/reboot-required.pkgs"
)

// flavourRE splits a Debian/Ubuntu kernel release "6.1.0-28-cloud-amd64" into
// ABI "6.1.0-28" and flavour "cloud-amd64".
var flavourRE = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)?-[0-9][0-9.]*-(.+)$`)

func kernelFlavour(release string) string {
	if m := flavourRE.FindStringSubmatch(release); m != nil {
		return m[1]
	}
	return ""
}

// KernelCollector reports running and installed kernels.
type KernelCollector struct {
	Root fs.FS
	Proc fs.FS
}

// Name implements Collector.
func (KernelCollector) Name() string { return "kernel" }

// Deps implements Collector.
func (KernelCollector) Deps() []string { return []string{"dpkg", "dpkgfiles"} }

// Collect implements Collector.
func (c KernelCollector) Collect(_ context.Context, run *Run) (Result, error) {
	b, err := rootfs.ReadFile(c.Proc, "/sys/kernel/osrelease", 4096)
	if err != nil {
		return nil, fmt.Errorf("running kernel: %w", err)
	}
	k := &model.Kernel{Running: strings.TrimSpace(string(b))}

	files, haveIndex := DepResult[*DpkgFilesResult](run, "dpkgfiles")
	dp, haveDpkg := DepResult[*DpkgResult](run, "dpkg")
	if haveIndex && haveDpkg {
		k.Installed = installedKernels(files.Index, dp.Packages)
		fillNewest(k, run)
	} else {
		run.Warnf("installed kernels unknown: dpkg file index unavailable")
	}

	k.RebootRequired = rootfs.Exists(c.Root, rebootRequiredPath)
	if k.RebootRequired {
		if b, err := rootfs.ReadFile(c.Root, rebootRequiredPkgsPath, 1<<20); err == nil {
			seen := map[string]bool{}
			for _, l := range strings.Fields(string(b)) {
				if !seen[l] {
					seen[l] = true
					k.RebootRequiredPackages = append(k.RebootRequiredPackages, l)
				}
			}
		}
	}
	return kernelResult{k}, nil
}

func installedKernels(ix *FileIndex, pkgs []model.Package) []model.KernelImage {
	byRef := make(map[string]model.Package, len(pkgs))
	for _, p := range pkgs {
		byRef[p.Ref()] = p
	}
	images := []model.KernelImage{}
	for p, ref := range ix.PathsWithPrefix(vmlinuzPrefix) {
		pkg, ok := byRef[ref]
		if !ok || pkg.Status != "installed" {
			continue
		}
		images = append(images, model.KernelImage{
			Package: pkg.Name,
			Version: pkg.Version,
			Release: strings.TrimPrefix(path.Base(p), "vmlinuz-"),
		})
	}
	sort.Slice(images, func(i, j int) bool {
		if images[i].Version != images[j].Version {
			return debVersionLess(images[j].Version, images[i].Version) // newest first
		}
		return images[i].Release < images[j].Release
	})
	return images
}

// fillNewest sets NewestInstalled, RunningPackage and RunningIsNewest. The
// newest image is chosen among images of the running kernel's flavour (a
// lowlatency image does not replace a generic one), falling back to all.
func fillNewest(k *model.Kernel, run *Run) {
	var running *model.KernelImage
	for i := range k.Installed {
		if k.Installed[i].Release == k.Running {
			running = &k.Installed[i]
		}
	}
	if running != nil {
		k.RunningPackage = running.Package
	} else {
		run.Warnf("running kernel %s is not provided by a distribution package (custom, WSL or removed kernel); whether a newer kernel is installed is unknown", k.Running)
	}
	if len(k.Installed) == 0 {
		return
	}
	flavour := kernelFlavour(k.Running)
	candidates := k.Installed
	if flavour != "" {
		var same []model.KernelImage
		for _, img := range k.Installed {
			if kernelFlavour(img.Release) == flavour {
				same = append(same, img)
			}
		}
		if len(same) > 0 {
			candidates = same
		}
	}
	newest := candidates[0] // Installed is sorted newest first
	k.NewestInstalled = newest.Release
	if running != nil {
		isNewest := !debVersionLess(running.Version, newest.Version)
		k.RunningIsNewest = &isNewest
	}
}

type kernelResult struct{ k *model.Kernel }

func (r kernelResult) Apply(s *model.Snapshot) { ensureHost(s).Kernel = r.k }
