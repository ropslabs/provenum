package match

import (
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// container is a running Docker container with its packages; os nil: its
// packages were not collected.
func container(id, name string, os *model.OSRelease, pkgs ...model.Package) model.Container {
	c := model.Container{ID: id, Name: name, Runtime: "docker", Image: name + ":latest", ImageID: "sha256:" + id, State: "running"}
	if os == nil {
		c.Inventory = &model.ContainerInventory{Status: model.StatusFailed, Error: "no package database"}
	} else {
		c.Inventory = &model.ContainerInventory{Status: model.StatusOK, OS: os, Packages: pkgs}
	}
	return c
}

var (
	bookwormOS = &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}
	trixieOS   = &model.OSRelease{ID: "debian", VersionID: "13", VersionCodename: "trixie"}
	alpineOS   = &model.OSRelease{ID: "alpine", VersionID: "3.20.3"}
)

// scoped returns the open findings by container name and advisory.
func (e *env) scoped() map[string]store.Finding {
	e.t.Helper()
	ws, err := e.st.WorkloadsByHost(e.t.Context(), hostID)
	if err != nil {
		e.t.Fatal(err)
	}
	names := map[int64]string{0: "host"}
	for _, w := range ws {
		names[w.ID] = w.Name
	}
	list, err := e.st.FindingsByHost(e.t.Context(), hostID)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]store.Finding{}
	for _, f := range list {
		n, ok := names[f.Scope]
		if !ok {
			n = "gone"
		}
		out[n+" "+f.Advisory] = f
	}
	return out
}

// A Debian container's packages are matched in its own scope with its own
// release; its fix comes with the image; a package from another repository
// in it is not assessed; containers not assessed get no finding; the
// findings of a container that is gone close.
func TestContainerMatching(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm,
		store.DebianAdvisory{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-2001", Status: "resolved",
			FixedVersion: "3.0.16-1~deb12u1", RepoVersion: "3.0.16-1~deb12u1"},
		store.DebianAdvisory{Release: "trixie", Source: "openssl", Advisory: "CVE-2099-2001", Status: "resolved",
			FixedVersion: "3.5.1-1", RepoVersion: "3.5.4-1~deb13u1"},
		store.DebianAdvisory{Release: "bookworm", Source: "nginx", Advisory: "CVE-2099-2002", Status: "resolved",
			FixedVersion: "1.22.1-9+deb12u12", RepoVersion: "1.22.1-9+deb12u12"})
	web := container("c1", "web", bookwormOS, pkg("libssl3", "openssl", "3.0.15-1~deb12u1"), pkg("nginx", "nginx", "1.27.3-1~bookworm"))
	app := container("c2", "app", trixieOS, pkg("libssl3t64", "openssl", "3.5.4-1~deb13u1"))
	e.containers = []model.Container{web, app,
		container("c3", "cache", nil),
		container("c4", "edge", alpineOS, pkg("libssl3", "openssl", "3.3.2-r0"))}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.16-1~deb12u1")})
	e.match()

	fs := e.scoped()
	f, ok := fs["web CVE-2099-2001"]
	if !ok || f.State != store.FindingFixPublished || len(f.Reasons) != 1 || f.Reasons[0] != ContainerFixReason(DistroDebian) ||
		f.Installed != "3.0.15-1~deb12u1" || f.Ecosystem != "Debian:bookworm" {
		t.Fatalf("web openssl: %+v", f)
	}
	if f.Usage.InUse != store.UsageUnknown {
		t.Errorf("web openssl usage: %+v", f.Usage)
	}
	for _, k := range []string{"host CVE-2099-2001", "app CVE-2099-2001", "web CVE-2099-2002", "cache CVE-2099-2001", "edge CVE-2099-2001"} {
		if f, ok := fs[k]; ok {
			t.Errorf("%s: %+v", k, f)
		}
	}
	origins, err := e.st.PackageOriginsByHost(t.Context(), hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(origins) != 1 || origins[0].Scope == 0 || origins[0].Name != "nginx" || origins[0].Basis != "version marker ~bookworm" {
		t.Errorf("origins: %+v", origins)
	}

	// The image is rebuilt with the fix: remediated.
	e.containers = []model.Container{
		container("c1", "web", bookwormOS, pkg("libssl3", "openssl", "3.0.16-1~deb12u1"), pkg("nginx", "nginx", "1.27.3-1~bookworm")), app}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.16-1~deb12u1")})
	e.match()
	if f := e.scoped()["web CVE-2099-2001"]; f.State != store.FindingRemediated {
		t.Errorf("rebuilt: %s %q", f.State, f.Reasons)
	}

	// Its packages could not be read: unknown, nothing closes.
	e.containers = []model.Container{
		container("c1", "web", bookwormOS, pkg("libssl3", "openssl", "3.0.15-1~deb12u1"), pkg("nginx", "nginx", "1.27.3-1~bookworm")), app}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.16-1~deb12u1")})
	e.match()
	if f := e.scoped()["web CVE-2099-2001"]; !store.FindingOpen(f.State) {
		t.Fatalf("reopened: %+v", f)
	}
	e.containers = []model.Container{container("c1", "web", nil), app}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.16-1~deb12u1")})
	e.match()
	if f := e.scoped()["web CVE-2099-2001"]; !store.FindingOpen(f.State) {
		t.Errorf("not collected closed it: %+v", f)
	}

	// The container is gone: its findings close.
	e.containers = []model.Container{app}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.16-1~deb12u1")})
	e.match()
	fs = e.scoped()
	for k, f := range fs {
		if store.FindingOpen(f.State) {
			t.Errorf("open after the container is gone: %s %+v", k, f)
		}
	}
	if f := fs["gone CVE-2099-2001"]; f.State != store.FindingPackageRemoved || len(f.Reasons) != 1 || f.Reasons[0] != reasonContainerGone {
		t.Errorf("gone: %+v", f)
	}
}

// Which containers are assessed, and with which distribution's data.
func TestContainerReleasesOf(t *testing.T) {
	states := map[string]store.FeedState{TrackerFeed: {Releases: []string{"bookworm", "trixie"}},
		DistroUbuntu.Feed(): {Releases: []string{"22.04", "24.04"}}}
	r := NewContainerReleases(debianEOL, states)
	w := func(status, id, version, codename string) store.Workload {
		return store.Workload{InventoryStatus: status, OSID: id, OSVersionID: version, OSCodename: codename}
	}
	for _, tc := range []struct {
		name                 string
		w                    store.Workload
		distro, release, why string
	}{
		{"debian", w("ok", "debian", "12", "bookworm"), "debian", "bookworm", ""},
		{"debian without codename", w("ok", "debian", "13", ""), "debian", "trixie", ""},
		{"debian not imported", w("ok", "debian", "11", "bullseye"), "debian", "", ContainerNoRelease(DistroDebian)},
		{"ubuntu", w("ok", "ubuntu", "24.04", "noble"), "ubuntu", "24.04", ""},
		{"ubuntu not imported", w("ok", "ubuntu", "20.04", "focal"), "ubuntu", "", "no vulnerability data for the container's Ubuntu release"},
		{"ubuntu without version", w("ok", "ubuntu", "", "noble"), "ubuntu", "", ContainerNoRelease(DistroUbuntu)},
		{"alpine", w("ok", "alpine", "3.20.3", ""), "", "", ContainerNotMatched},
		{"not collected", w("failed", "", "", ""), "", "", ContainerNotCollected},
	} {
		d, release, why := r.Of(tc.w)
		if d.ID != tc.distro || release != tc.release || why != tc.why {
			t.Errorf("%s: %q %q %q, want %q %q %q", tc.name, d.ID, release, why, tc.distro, tc.release, tc.why)
		}
	}
	// Canonical's data not loaded: Ubuntu containers are not assessed,
	// Debian's still are.
	r = NewContainerReleases(debianEOL, map[string]store.FeedState{TrackerFeed: states[TrackerFeed]})
	if _, _, why := r.Of(w("ok", "ubuntu", "24.04", "noble")); why != ContainerNoRelease(DistroUbuntu) {
		t.Errorf("without Canonical's data: %q", why)
	}
	if _, release, _ := r.Of(w("ok", "debian", "12", "bookworm")); release != "bookworm" {
		t.Errorf("Debian without Canonical's data: %q", release)
	}
}

// An Ubuntu container is matched with Canonical's data whatever the host
// runs (here Debian 12): the packages of the real ubuntu:24.04 fixture
// (testdata/rootfs/ubuntu-24.04) against the synthetic rows of the golden
// test, with the same outcomes as on a host, but its fixes come with the
// image. A fix only Ubuntu Pro has is in no public image: affected, with
// the reason. Its kernel packages say nothing (the kernel is the host's);
// a release Canonical's data has not imported is not assessed; an image
// that moved from Ubuntu to Debian closes its findings.
func TestUbuntuContainerMatching(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, store.DebianAdvisory{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-2001",
		Status: "resolved", FixedVersion: "3.0.16-1~deb12u1", RepoVersion: "3.0.16-1~deb12u1"})
	// A kernel CVE fixed after the fixture's kernels: not the container's.
	kernel := []store.UbuntuKernelAdvisory{{Release: "24.04", Advisory: "CVE-2099-1001", Priority: "high",
		Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-152.152")}}}
	e.ubuntuFeedKernel([]string{"24.04"}, goldenUbuntuRows(), kernel)
	noble := rootfsSnapshot(t, "ubuntu-24.04", "6.8.0-149-generic", "#149-Ubuntu SMP PREEMPT_DYNAMIC Fri Nov 14 10:00:00 UTC 2026").Packages
	nobleOS := &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"}
	jammyOS := &model.OSRelease{ID: "ubuntu", VersionID: "22.04", VersionCodename: "jammy"}
	host := []model.Package{pkg("libssl3", "openssl", "3.0.16-1~deb12u1")}
	e.containers = []model.Container{
		container("c1", "web", bookwormOS, pkg("libssl3", "openssl", "3.0.15-1~deb12u1")),
		container("c2", "app", nobleOS, noble...),
		container("c3", "old", jammyOS, pkg("libssl3", "openssl", "3.0.2-0ubuntu1.15")),
	}
	e.scan(host)
	e.match()

	fs := e.scoped()
	if f := fs["web CVE-2099-2001"]; f.State != store.FindingFixPublished || f.Ecosystem != "Debian:bookworm" ||
		len(f.Reasons) != 1 || f.Reasons[0] != ContainerFixReason(DistroDebian) {
		t.Errorf("Debian container: %+v", f)
	}
	var app []string
	for k, f := range fs {
		if strings.HasPrefix(k, "app ") {
			app = append(app, f.Advisory)
			if f.Ecosystem != "Ubuntu:24.04" || f.Usage.InUse != store.UsageUnknown {
				t.Errorf("%s: %+v", k, f)
			}
		}
	}
	slices.Sort(app)
	// As the golden file has them for a host: 0101, 0103, 0104, 0106.
	if want := []string{"CVE-2099-0101", "CVE-2099-0103", "CVE-2099-0104", "CVE-2099-0106"}; !slices.Equal(app, want) {
		t.Fatalf("app findings %v, want %v", app, want)
	}
	for _, adv := range []string{"CVE-2099-0101", "CVE-2099-0106"} {
		if f := fs["app "+adv]; f.State != store.FindingFixPublished || len(f.Reasons) != 1 ||
			f.Reasons[0] != "fixed in Ubuntu: pull or rebuild the image (container packages are not upgraded in place)" {
			t.Errorf("app %s: %+v", adv, f)
		}
	}
	if f := fs["app CVE-2099-0103"]; f.State != store.FindingAffected || len(f.Reasons) != 1 || f.Reasons[0] != reasonProImage ||
		!ProOnly(f.Reasons[0]) || f.FixedVersion != "8.5.0-2ubuntu10.16+esm1" {
		t.Errorf("app Pro only: %+v", f)
	}
	if f := fs["app CVE-2099-0104"]; f.State != store.FindingAffected || f.Urgency != "negligible" || len(f.Reasons) != 0 {
		t.Errorf("app no fix: %+v", f)
	}
	for k, f := range fs {
		if strings.HasPrefix(k, "old ") || strings.HasSuffix(k, "CVE-2099-1001") || strings.HasPrefix(k, "host ") {
			t.Errorf("%s: %+v", k, f)
		}
	}
	origins, err := e.st.PackageOriginsByHost(t.Context(), hostID)
	if err != nil {
		t.Fatal(err)
	}
	if len(origins) != 0 {
		t.Errorf("origins of Ubuntu's own packages: %+v", origins)
	}

	// The image is rebuilt on Debian: its Ubuntu findings close.
	e.containers = []model.Container{e.containers[0],
		container("c2", "app", bookwormOS, pkg("libssl3", "openssl", "3.0.16-1~deb12u1")), e.containers[2]}
	e.scan(host)
	e.match()
	if f := e.scoped()["app CVE-2099-0101"]; f.State != store.FindingPackageRemoved || len(f.Reasons) != 1 ||
		f.Reasons[0] != "image moved from Ubuntu 24.04 to Debian bookworm" {
		t.Errorf("moved: %+v", f)
	}
}
