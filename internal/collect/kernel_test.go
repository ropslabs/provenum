package collect

import (
	"context"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

// procWithKernel is /proc of a running Debian kernel. The build string has
// the format of Debian's kernel packaging (debian/rules.real:
// KBUILD_BUILD_VERSION_TIMESTAMP="$(DEB_VENDOR) $(SOURCEVERSION) (date)").
func procWithKernel(release string) fstest.MapFS {
	return fstest.MapFS{
		"sys/kernel/osrelease": {Data: []byte(release + "\n")},
		"sys/kernel/version":   {Data: []byte(testBuild + "\n")},
	}
}

const testBuild = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-20)"

// fixtureDeps returns dpkg and dpkgfiles results for a fixture root.
func fixtureDeps(t *testing.T, root string) map[string]Result {
	t.Helper()
	fsys := openFixtureRoot(t, root)
	pkgs, err := ReadDpkg(fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	ix, err := BuildFileIndex(fsys, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Result{"dpkg": &DpkgResult{Packages: pkgs}, "dpkgfiles": &DpkgFilesResult{Index: ix}}
}

// withSys adds a readable /sys/kernel without live patches to root.
func withSys(root fstest.MapFS) fstest.MapFS {
	if _, ok := root["sys/kernel"]; !ok {
		root["sys/kernel"] = &fstest.MapFile{Mode: fs.ModeDir | 0o555}
	}
	return root
}

func collectKernel(t *testing.T, root fstest.MapFS, running string, deps map[string]Result) (*model.Kernel, []string) {
	t.Helper()
	run := &Run{results: deps}
	root = withSys(root)
	res, err := KernelCollector{Root: root, Proc: procWithKernel(running)}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	return s.Host.Kernel, run.warnings()
}

func boolp(b bool) *bool { return &b }

func TestKernelFixtures(t *testing.T) {
	deb := fixtureDeps(t, "debian-12")
	ubu := fixtureDeps(t, "ubuntu-24.04")
	tests := []struct {
		name       string
		deps       map[string]Result
		running    string
		wantPkg    string
		wantNewest string
		wantIsNew  *bool
		wantWarn   bool
	}{
		{name: "debian older running", deps: deb, running: "6.1.0-56-amd64", wantPkg: "linux-image-6.1.0-56-amd64", wantNewest: "6.1.0-57-amd64", wantIsNew: boolp(false)},
		{name: "debian newest running", deps: deb, running: "6.1.0-57-amd64", wantPkg: "linux-image-6.1.0-57-amd64", wantNewest: "6.1.0-57-amd64", wantIsNew: boolp(true)},
		{name: "ubuntu older running", deps: ubu, running: "6.8.0-149-generic", wantPkg: "linux-image-6.8.0-149-generic", wantNewest: "6.8.0-151-generic", wantIsNew: boolp(false)},
		// Custom kernel on a host with packaged kernels: newest is known, comparison is not.
		{name: "custom running kernel", deps: deb, running: "6.12.0-custom", wantNewest: "6.1.0-57-amd64", wantWarn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, warns := collectKernel(t, fstest.MapFS{}, tt.running, tt.deps)
			if k.Running != tt.running || k.Build != testBuild || k.RunningPackage != tt.wantPkg || k.NewestInstalled != tt.wantNewest {
				t.Errorf("got %+v", k)
			}
			if !reflect.DeepEqual(k.RunningIsNewest, tt.wantIsNew) {
				t.Errorf("RunningIsNewest = %v, want %v", deref(k.RunningIsNewest), deref(tt.wantIsNew))
			}
			if len(k.Installed) != 2 || k.Installed[0].Release != tt.wantNewest {
				t.Errorf("installed (newest first): %+v", k.Installed)
			}
			if (len(warns) > 0) != tt.wantWarn {
				t.Errorf("warnings: %v", warns)
			}
			if k.RebootRequired {
				t.Error("reboot-required should be false")
			}
		})
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

// WSL (and containers) have no kernel image package: newest installed is
// unknown, and the snapshot must say so instead of guessing.
func TestKernelWSLNewestUnknown(t *testing.T) {
	deps := fixtureDeps(t, "debian-12")
	// Same root but without kernel images: drop the image packages.
	dp := as[*DpkgResult](t, deps["dpkg"])
	var noKernel []model.Package
	for _, p := range dp.Packages {
		if len(p.Name) < 12 || p.Name[:12] != "linux-image-" {
			noKernel = append(noKernel, p)
		}
	}
	deps = map[string]Result{"dpkg": &DpkgResult{Packages: noKernel}, "dpkgfiles": deps["dpkgfiles"]}

	k, warns := collectKernel(t, fstest.MapFS{}, "6.18.33.2-microsoft-standard-WSL2", deps)
	if k.Running != "6.18.33.2-microsoft-standard-WSL2" {
		t.Errorf("running %q", k.Running)
	}
	if k.NewestInstalled != "" || k.RunningIsNewest != nil || k.RunningPackage != "" {
		t.Errorf("newest must be unknown: %+v", k)
	}
	if k.Installed == nil || len(k.Installed) != 0 {
		t.Errorf("installed must be known-empty, got %#v", k.Installed)
	}
	if len(warns) != 1 {
		t.Errorf("expected one warning, got %v", warns)
	}
}

func TestKernelWithoutIndex(t *testing.T) {
	root := fstest.MapFS{
		"run/reboot-required":      {Data: []byte("*** System restart required ***\n")},
		"run/reboot-required.pkgs": {Data: []byte("linux-image-6.1.0-57-amd64\nlibc6\nlibc6\n")},
	}
	k, warns := collectKernel(t, root, "6.1.0-56-amd64", nil)
	if k.Installed != nil || k.NewestInstalled != "" || k.RunningIsNewest != nil {
		t.Errorf("unknown without index: %+v", k)
	}
	if len(warns) != 1 {
		t.Errorf("warnings: %v", warns)
	}
	if !k.RebootRequired || !reflect.DeepEqual(k.RebootRequiredPackages, []string{"linux-image-6.1.0-57-amd64", "libc6"}) {
		t.Errorf("reboot required: %+v", k)
	}
	if _, err := (KernelCollector{Root: root, Proc: fstest.MapFS{}}).Collect(context.Background(), &Run{}); err == nil {
		t.Error("missing osrelease must fail")
	}
}

func TestKernelFlavourSelection(t *testing.T) {
	k := &model.Kernel{
		Running: "6.8.0-40-generic",
		Installed: []model.KernelImage{
			{Package: "linux-image-6.8.0-50-lowlatency", Version: "6.8.0-50.50", Release: "6.8.0-50-lowlatency"},
			{Package: "linux-image-6.8.0-45-generic", Version: "6.8.0-45.45", Release: "6.8.0-45-generic"},
			{Package: "linux-image-6.8.0-40-generic", Version: "6.8.0-40.40", Release: "6.8.0-40-generic"},
		},
	}
	fillNewest(k, &Run{})
	if k.NewestInstalled != "6.8.0-45-generic" || k.RunningIsNewest == nil || *k.RunningIsNewest {
		t.Errorf("flavour-aware newest: %+v", k)
	}
	for rel, want := range map[string]string{
		"6.1.0-28-cloud-amd64":              "cloud-amd64",
		"6.8.0-45-generic":                  "generic",
		"6.18.33.2-microsoft-standard-WSL2": "",
		"5.15.0-1060-azure":                 "azure",
	} {
		if got := kernelFlavour(rel); got != want {
			t.Errorf("flavour(%s) = %q, want %q", rel, got, want)
		}
	}
}

// Without /proc/sys/kernel/version the build is unknown: empty, with a
// warning, and the rest is still reported.
func TestKernelBuildUnknown(t *testing.T) {
	run := &Run{results: fixtureDeps(t, "debian-12")}
	proc := fstest.MapFS{"sys/kernel/osrelease": {Data: []byte("6.1.0-57-amd64\n")}}
	res, err := KernelCollector{Root: withSys(fstest.MapFS{}), Proc: proc}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	if k := s.Host.Kernel; k.Build != "" || k.RunningPackage != "linux-image-6.1.0-57-amd64" {
		t.Errorf("got %+v", k)
	}
	if w := run.warnings(); len(w) != 1 || !strings.Contains(w[0], "build unknown") {
		t.Errorf("warnings: %v", w)
	}
}

// Live patches (/sys/kernel/livepatch): every loaded patch with its
// enabled and transition files; none loaded is known-empty, an unreadable
// /sys/kernel unknown (nil, with a warning), never "none".
func TestKernelLivepatches(t *testing.T) {
	dir := &fstest.MapFile{Mode: fs.ModeDir | 0o555}
	tests := []struct {
		name  string
		root  fstest.MapFS
		want  []model.Livepatch
		warns int
	}{
		{"no CONFIG_LIVEPATCH", fstest.MapFS{"sys/kernel": dir}, []model.Livepatch{}, 0},
		{"none loaded", fstest.MapFS{"sys/kernel/livepatch": dir}, []model.Livepatch{}, 0},
		{"enabled and in transition", fstest.MapFS{
			"sys/kernel/livepatch/lkp_Ubuntu_6_8_0_51_52_generic_110/enabled":    {Data: []byte("1\n")},
			"sys/kernel/livepatch/lkp_Ubuntu_6_8_0_51_52_generic_110/transition": {Data: []byte("0\n")},
			"sys/kernel/livepatch/kpatch_fix/enabled":                            {Data: []byte("0\n")},
			"sys/kernel/livepatch/kpatch_fix/transition":                         {Data: []byte("1\n")},
		}, []model.Livepatch{{Name: "kpatch_fix", Transition: true}, {Name: "lkp_Ubuntu_6_8_0_51_52_generic_110", Enabled: true}}, 0},
		{"no /sys", fstest.MapFS{}, nil, 1},
		{"unreadable flag", fstest.MapFS{"sys/kernel/livepatch/p/enabled": {Data: []byte("yes\n")}}, nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := &Run{}
			res, err := KernelCollector{Root: tt.root, Proc: procWithKernel("6.8.0-51-generic")}.Collect(context.Background(), run)
			if err != nil {
				t.Fatal(err)
			}
			var s model.Snapshot
			res.Apply(&s)
			if got := s.Host.Kernel.Livepatches; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("livepatches = %#v, want %#v", got, tt.want)
			}
			var lw int
			for _, w := range run.warnings() {
				if strings.Contains(w, "live patches unknown") {
					lw++
				}
			}
			if lw != tt.warns {
				t.Errorf("warnings: %v", run.warnings())
			}
		})
	}
}
