package match

import (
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
	if !ok || f.State != store.FindingFixPublished || len(f.Reasons) != 1 || f.Reasons[0] != ReasonContainerFix ||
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
