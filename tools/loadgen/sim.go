package main

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// simOptions shape the simulated fleet.
type simOptions struct {
	Seed       uint64
	Containers float64 // average containers per host
	FailRate   float64 // chance that a collector fails in a run
	Drift      float64 // chance per run that a host upgrades some packages
	Recreate   float64 // chance per run that a container is recreated (new ID)
	// Debian: real package versions instead of made-up ones (nil: made up);
	// Patched is the share of a host's packages already at the current
	// version.
	Debian  *debianPool
	Patched float64
}

// imageProfile is a container image: containers of the same image share
// their package set, as they do on real hosts.
type imageProfile struct {
	image string
	os    model.OSRelease
	pkgs  []model.Package
}

// fleet holds what simulated hosts share: the package name pool and the
// image profiles.
type fleet struct {
	opt      simOptions
	names    []string
	profiles []imageProfile
}

func newFleet(opt simOptions) *fleet {
	rng := rand.New(rand.NewPCG(opt.Seed, 1)) //nolint:gosec // G404: a seeded, reproducible simulation, not security
	f := &fleet{opt: opt, names: make([]string, 3000)}
	for i := range f.names {
		f.names[i] = fmt.Sprintf("lib%s%04d", []string{"ssl", "c", "xml", "z", "py", "perl", "gnu", "sys"}[i%8], i)
	}
	images := []struct {
		image string
		os    model.OSRelease
		n     int
	}{
		{"nginx:1.27", model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}, 150},
		{"postgres:16", model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}, 160},
		{"redis:7", model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}, 90},
		{"registry.example.org/app/api:2.3", model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}, 250},
		{"registry.example.org/app/worker:2.3", model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}, 240},
		{"grafana/grafana:11", model.OSRelease{ID: "ubuntu", VersionID: "22.04", VersionCodename: "jammy"}, 120},
		{"python:3.12-slim", model.OSRelease{ID: "debian", VersionID: "13", VersionCodename: "trixie"}, 100},
		{"traefik:3", model.OSRelease{ID: "alpine", VersionID: "3.20"}, 0}, // no dpkg: unsupported
	}
	for _, im := range images {
		f.profiles = append(f.profiles, imageProfile{image: im.image, os: im.os, pkgs: f.packages(rng, im.n)})
	}
	return f
}

// packages picks n distinct packages with Debian-style versions.
func (f *fleet) packages(rng *rand.Rand, n int) []model.Package {
	out := make([]model.Package, 0, n)
	for _, i := range rng.Perm(len(f.names))[:n] {
		v := fmt.Sprintf("%d.%d.%d-%d", 1+rng.IntN(5), rng.IntN(20), rng.IntN(10), 1+rng.IntN(4))
		if rng.IntN(3) == 0 {
			v += "+deb12u" + strconv.Itoa(1+rng.IntN(5))
		}
		src := f.names[i]
		if rng.IntN(4) == 0 {
			src = f.names[(i/4)*4] // several binaries built from one source
		}
		out = append(out, model.Package{Name: f.names[i], Arch: "amd64", Version: v, SourceName: src, SourceVersion: v,
			Status: "installed", Want: "install"})
	}
	return out
}

type simContainer struct {
	id      string
	name    string
	profile int
	created time.Time
	pkgs    []model.Package // the profile's packages, plus changes made inside
}

// simHost is one simulated host. Its state drifts from run to run.
type simHost struct {
	f          *fleet
	name       string
	rng        *rand.Rand
	machineID  string
	kernel     string
	pkgs       []model.Package
	deb        *debHost                 // with simOptions.Debian
	avail      []model.AvailablePackage // what apt offers (Debian only)
	units      []model.Unit
	containers []simContainer
	nextID     int
}

func (f *fleet) host(i int, name string) *simHost {
	rng := rand.New(rand.NewPCG(f.opt.Seed, uint64(i)+100)) //nolint:gosec // G404, G115: a seeded simulation; i is a small index
	h := &simHost{f: f, name: name, rng: rng, machineID: fmt.Sprintf("%032x", rng.Uint64()),
		kernel: "6.1.0-" + strconv.Itoa(25+rng.IntN(5)) + "-amd64"}
	if n := 600 + rng.IntN(800); f.opt.Debian != nil {
		h.deb = f.opt.Debian.pick(rng, n, f.opt.Patched)
		h.pkgs, h.avail = f.opt.Debian.packages(h.deb)
	} else {
		h.pkgs = f.packages(rng, n)
	}
	for u := range 60 + rng.IntN(90) {
		h.units = append(h.units, model.Unit{Name: fmt.Sprintf("svc%03d.service", u), Type: "service", LoadState: "loaded",
			ActiveState: "active", SubState: "running", Package: h.pkgs[u%len(h.pkgs)].Ref()})
	}
	n := poisson(rng, f.opt.Containers)
	for range n {
		h.addContainer(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	}
	return h
}

// poisson draws from a Poisson distribution with mean lambda (Knuth).
func poisson(rng *rand.Rand, lambda float64) int {
	if lambda <= 0 {
		return 0
	}
	limit, k, p := math.Exp(-lambda), 0, 1.0
	for {
		p *= rng.Float64()
		if p <= limit {
			return k
		}
		k++
	}
}

func (h *simHost) addContainer(at time.Time) {
	p := h.rng.IntN(len(h.f.profiles))
	h.nextID++
	h.containers = append(h.containers, simContainer{id: fmt.Sprintf("%012x%04d", h.rng.Uint64()&0xffffffffffff, h.nextID),
		name: fmt.Sprintf("%s-%d", baseName(h.f.profiles[p].image), h.nextID), profile: p, created: at,
		pkgs: h.f.profiles[p].pkgs})
}

func baseName(image string) string {
	for i := len(image) - 1; i >= 0; i-- {
		if image[i] == '/' {
			image = image[i+1:]
			break
		}
	}
	for i := range image {
		if image[i] == ':' {
			return image[:i]
		}
	}
	return image
}

// drift changes the host the way time does: package upgrades, now and then
// a recreated container.
func (h *simHost) drift(at time.Time) {
	if h.deb != nil && h.rng.Float64() < h.f.opt.Drift {
		h.deb.upgrade(h.rng, 1+h.rng.IntN(20))
		h.pkgs, h.avail = h.f.opt.Debian.packages(h.deb)
	} else if h.deb == nil && h.rng.Float64() < h.f.opt.Drift {
		h.pkgs = append([]model.Package(nil), h.pkgs...)
		for range 1 + h.rng.IntN(20) {
			p := &h.pkgs[h.rng.IntN(len(h.pkgs))]
			p.Version += "+u1"
			p.SourceVersion = p.Version
		}
	}
	for i := range h.containers {
		if h.rng.Float64() < h.f.opt.Recreate {
			c := &h.containers[i]
			h.nextID++
			c.id = fmt.Sprintf("%012x%04d", h.rng.Uint64()&0xffffffffffff, h.nextID)
			c.created = at
		}
	}
}

// snapshot builds the host's snapshot at a time. Collectors fail at random;
// a failed collector's section is omitted, as provenum-collect does.
func (h *simHost) snapshot(at time.Time) ([]byte, error) {
	h.drift(at)
	fail := func() bool { return h.rng.Float64() < h.f.opt.FailRate }
	s := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: at.UTC(),
		Agent: model.Agent{Name: "provenum-collect", Version: "loadgen", Root: true}}
	run := func(name string, ok bool, err string) bool {
		r := model.CollectorRun{Name: name, Status: model.StatusOK, DurationMS: int64(5 + h.rng.IntN(200))}
		if !ok {
			r.Status, r.Error = model.StatusFailed, err
		}
		s.Collectors = append(s.Collectors, r)
		return ok
	}
	s.Host = &model.Host{Hostname: h.name, MachineID: h.machineID, Arch: "x86_64"}
	run("host", true, "")
	if run("osrelease", true, "") {
		s.Host.OS = &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm", PrettyName: "Debian GNU/Linux 12 (bookworm)"}
	}
	newest := true
	if run("kernel", !fail(), "read /proc/sys/kernel/osrelease: simulated failure") {
		s.Host.Kernel = &model.Kernel{Running: h.kernel, NewestInstalled: h.kernel, RunningIsNewest: &newest}
	}
	dpkgOK := run("dpkg", !fail(), "open /var/lib/dpkg/status: simulated failure")
	if dpkgOK {
		s.Packages = h.pkgs
	}
	if h.deb != nil {
		switch {
		case !dpkgOK:
			s.Collectors = append(s.Collectors, model.CollectorRun{Name: "aptsources", Status: model.StatusSkipped, Error: "needs dpkg"})
		case run("aptsources", !fail(), "open /var/lib/apt/lists: simulated failure"):
			s.AptSources = []model.AptSource{{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"},
				Suites: []string{"bookworm", "bookworm-updates", "bookworm-security"}, Components: []string{"main"}}}
			s.AptLists = []model.AptList{{ID: "main", Codename: "bookworm", ModifiedAt: at.Add(-time.Hour).UTC()},
				{ID: "security", Codename: "bookworm-security", ModifiedAt: at.Add(-time.Hour).UTC()}}
			s.Available = h.avail
		}
	}
	if run("systemd", !fail(), "connect to D-Bus: simulated failure") {
		s.Units = h.units
	}
	dockerOK := run("containers.docker", !fail(), "docker is installed but its API socket /run/docker.sock is not available: simulated")
	s.Collectors = append(s.Collectors, model.CollectorRun{Name: "containers.podman", Status: model.StatusSkipped, Error: "podman is not installed"})
	if dockerOK {
		s.Containers = []model.Container{}
		pkgsOK := !fail()
		for _, c := range h.containers {
			p := h.f.profiles[c.profile]
			mc := model.Container{ID: c.id, Name: c.name, Runtime: "docker", Image: p.image, ImageID: "sha256:" + fmt.Sprintf("%064x", c.profile),
				State: "running", PID: 1000 + h.rng.IntN(30000), CreatedAt: c.created,
				Compose: &model.Compose{Project: "app", Service: baseName(p.image)}}
			if pkgsOK {
				inv := &model.ContainerInventory{Status: model.StatusOK, OS: &p.os, Packages: c.pkgs}
				if p.pkgs == nil {
					inv = &model.ContainerInventory{Status: model.StatusUnsupported, OS: &p.os, Error: "no dpkg database"}
				}
				mc.Inventory = inv
			}
			s.Containers = append(s.Containers, mc)
		}
		if pkgsOK {
			run("containerpkgs", true, "")
		} else {
			run("containerpkgs", false, "simulated failure")
		}
	} else {
		s.Collectors = append(s.Collectors, model.CollectorRun{Name: "containerpkgs", Status: model.StatusSkipped, Error: "no container runtime collector succeeded"})
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("snapshot of %s: %w", h.name, err)
	}
	return b, nil
}
