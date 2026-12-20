package match

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Source names as dpkg records them (bookworm-security Packages index,
// 2026-12-07; noble-updates and jammy-updates, 2026-12-20) and as the
// Debian Security Tracker and Canonical's data name them.
func TestAdvisorySource(t *testing.T) {
	for src, want := range map[string]string{
		"linux-signed-amd64":      "linux",
		"linux-signed-arm64":      "linux",
		"linux-signed-i386":       "linux",
		"linux-signed-6.12-amd64": "linux-6.12",
		"linux-signed-6.12-arm64": "linux-6.12",
		"linux":                   "linux",
		"linux-6.12":              "linux-6.12",
		// Ubuntu: the signed image's source to the variant.
		"linux-signed":                     "linux",
		"linux-signed-hwe-6.17":            "linux-hwe-6.17",
		"linux-signed-aws":                 "linux-aws",
		"linux-signed-aws-7.0":             "linux-aws-7.0",
		"linux-signed-azure-fde-6.14":      "linux-azure-fde-6.14",
		"linux-signed-lowlatency-hwe-6.11": "linux-lowlatency-hwe-6.11",
		"linux-hwe-6.17":                   "linux-hwe-6.17",
		"linux-meta-hwe-6.17":              "linux-meta-hwe-6.17",
		// Not the kernel.
		"linux-atm":      "linux-atm",
		"linux-base":     "linux-base",
		"linuxptp":       "linuxptp",
		"openssl":        "openssl",
		"linux-ftpd":     "linux-ftpd",
		"linux-firmware": "linux-firmware",
	} {
		if got := AdvisorySource(src); got != want {
			t.Errorf("AdvisorySource(%q) = %q, want %q", src, got, want)
		}
	}
	for src, want := range map[string]bool{
		"linux": true, "linux-6.12": true, "linux-5.10": true,
		"linux-atm": false, "linux-base": false, "linuxptp": false, "linux-signed-amd64": false, "linux-entra-sso": false,
	} {
		if got := kernelSource(src); got != want {
			t.Errorf("kernelSource(%q) = %v", src, got)
		}
	}
}

func TestDebianBuildVersion(t *testing.T) {
	for build, want := range map[string]string{
		"#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-20)":            "6.1.192-3",
		"#1 SMP PREEMPT_DYNAMIC Debian 6.12.115-2~deb12u1 (2026-10-02)\n": "6.12.115-2~deb12u1",
		"#1 SMP PREEMPT_DYNAMIC Debian 6.12.95-1~bpo12+1 (2026-07-01)":    "6.12.95-1~bpo12+1",
		"#1 SMP Debian 5.10.237-1 (2025-05-19)":                           "5.10.237-1",
		// Ubuntu, WSL, custom kernels: not Debian's.
		"#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024": "",
		"#1 SMP PREEMPT_DYNAMIC Thu Oct  9 18:43:29 UTC 2025":         "",
		"": "",
	} {
		if got := debianBuildVersion(build); got != want {
			t.Errorf("debianBuildVersion(%q) = %q, want %q", build, got, want)
		}
	}
}

// image is an installed signed kernel image or meta package.
func image(name, version, src string) store.Component {
	return deb(name, "amd64", version, src, strings.Replace(version, "-", "+", 1))
}

func build(v string) string { return "#1 SMP PREEMPT_DYNAMIC Debian " + v + " (2026-11-20)" }

func kernelInput(running, buildVersion, pkg string, comps []store.Component, images ...model.KernelImage) DebianInput {
	in := baseInput()
	in.Components = append(slices.Clone(comps), deb("linux-libc-dev", "amd64", "6.1.192-3", "linux", "6.1.192-3"))
	b := ""
	if buildVersion != "" {
		b = build(buildVersion)
	}
	in.Kernel = &KernelInput{Running: running, Build: b, RunningPackage: pkg, Images: images}
	return in
}

func img(pkg, version, release string) model.KernelImage {
	return model.KernelImage{Package: pkg, Version: version, Release: release}
}

func TestKernelOutcomes(t *testing.T) {
	k56 := image("linux-image-6.1.0-56-amd64", "6.1.192-2", "linux-signed-amd64")
	k57 := image("linux-image-6.1.0-57-amd64", "6.1.192-3", "linux-signed-amd64")
	meta := image("linux-image-amd64", "6.1.192-3", "linux-signed-amd64")
	i56 := img(k56.Name, k56.Version, "6.1.0-56-amd64")
	i57 := img(k57.Name, k57.Version, "6.1.0-57-amd64")
	// linux-6.12 on bookworm: both uploads install 6.12.115+deb12-amd64.
	k612 := image("linux-image-6.12.115+deb12-amd64", "6.12.115-2~deb12u1", "linux-signed-6.12-amd64")
	i612 := img(k612.Name, k612.Version, "6.12.115+deb12-amd64")

	type want struct {
		kind, state, unconfirmed string
		reason                   string // substring of the first reason
	}
	none := want{}
	tests := []struct {
		name    string
		in      DebianInput
		offered []model.AvailablePackage
		adv     store.DebianAdvisory
		want    want
		gaps    []string // substrings, in order
	}{
		{
			name: "no fix: affected, compared with the running build",
			in:   kernelInput("6.1.0-56-amd64", "6.1.192-2", k56.Name, []store.Component{k56, k57}, i57, i56),
			adv:  adv("linux", "CVE-2099-0001", "open", ""),
			want: want{kind: Vulnerable, state: store.FindingAffected},
		},
		{
			name: "fixed image installed, not running: reboot",
			in:   kernelInput("6.1.0-56-amd64", "6.1.192-2", k56.Name, []store.Component{k56, k57}, i57, i56),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"),
			want: want{kind: Vulnerable, state: store.FindingFixAvailable, reason: "fixed kernel 6.1.0-57-amd64 (6.1.192-3) installed, not running: reboot needed"},
		},
		{
			name: "running the fix: fixed",
			in:   kernelInput("6.1.0-57-amd64", "6.1.192-3", k57.Name, []store.Component{k56, k57}, i57, i56),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"),
			want: want{kind: Fixed},
		},
		{
			// The image of the running release was replaced in place
			// (same name, newer upload): the package says fixed, the
			// running build does not.
			name: "in-place upgrade of the running release: reboot",
			in:   kernelInput("6.12.115+deb12-amd64", "6.12.115-1~deb12u1", k612.Name, []store.Component{k612}, i612),
			adv:  adv("linux-6.12", "CVE-2099-0001", "resolved", "6.12.115-2~deb12u1"),
			want: want{kind: Vulnerable, state: store.FindingFixAvailable, reason: "fixed kernel 6.12.115+deb12-amd64 (6.12.115-2~deb12u1) installed, not running"},
		},
		{
			name:    "apt offers the fix through the meta package",
			in:      kernelInput("6.1.0-57-amd64", "6.1.192-3", k57.Name, []store.Component{k57, meta}, i57),
			offered: []model.AvailablePackage{available("linux-image-amd64", "amd64", model.AvailableVersion{Version: "6.1.199-1", Lists: []string{"security"}})},
			adv:     adv("linux", "CVE-2099-0001", "resolved", "6.1.199-1"),
			want:    want{kind: Vulnerable, state: store.FindingFixAvailable, reason: "linux-image-amd64 6.1.199-1 in the configured package sources; reboot needed after the upgrade"},
		},
		{
			name: "fix nowhere: fix_published",
			in:   kernelInput("6.1.0-57-amd64", "6.1.192-3", k57.Name, []store.Component{k57, meta}, i57),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.199-1"),
			want: want{kind: Vulnerable, state: store.FindingFixPublished, reason: "no kernel image of linux in the configured package sources"},
		},
		{
			name: "build unknown, image below the fix: vulnerable for sure",
			in:   kernelInput("6.1.0-56-amd64", "", k56.Name, []store.Component{k56}, i56),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"),
			want: want{kind: Vulnerable, state: store.FindingFixPublished},
			gaps: []string{"build of the running kernel unknown"},
		},
		{
			name: "build unknown, image at the fix: undecided",
			in:   kernelInput("6.1.0-57-amd64", "", k57.Name, []store.Component{k57}, i57),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"),
			want: none,
			gaps: []string{"build of the running kernel unknown"},
		},
		{
			name: "custom kernel, Debian images installed: unconfirmed",
			in:   kernelInput("6.15.0-custom", "", "", []store.Component{k56, k57}, i57, i56),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.199-1"),
			want: want{kind: Vulnerable, state: store.FindingFixPublished, unconfirmed: "the running kernel 6.15.0-custom is not from a Debian package; compared with the newest installed image linux-image-6.1.0-57-amd64 6.1.192-3"},
			gaps: []string{"running kernel 6.15.0-custom is not from a Debian package: kernel findings are unconfirmed"},
		},
		{
			name: "custom kernel, newest image fixed: undecided",
			in:   kernelInput("6.15.0-custom", "", "", []store.Component{k57}, i57),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"),
			want: none,
			gaps: []string{"not from a Debian package"},
		},
		{
			name: "WSL: no image, linux-libc-dev only",
			in:   kernelInput("6.18.33.2-microsoft-standard-WSL2", "", "", nil),
			adv:  adv("linux", "CVE-2099-0001", "open", ""),
			want: none,
			gaps: []string{"running kernel 6.18.33.2-microsoft-standard-WSL2 is not from a Debian package (WSL, custom build): kernel advisories are not matched"},
		},
		{
			name: "6.12 running, 6.1 installed: only linux-6.12 is matched",
			in:   kernelInput("6.12.115+deb12-amd64", "6.12.115-2~deb12u1", k612.Name, []store.Component{k57, k612}, i612, i57),
			adv:  adv("linux", "CVE-2099-0001", "open", ""),
			want: none,
			gaps: []string{"kernel linux is installed but not running: its advisories are not matched"},
		},
		{
			// A build of another series than the running image's
			// package: not trusted, compared by the package version.
			name: "build of another series: not exact",
			in:   kernelInput("6.1.0-57-amd64", "6.12.118-1~deb12u1", k57.Name, []store.Component{k57}, i57),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"),
			want: none,
			gaps: []string{"build of the running kernel unknown"},
		},
		{
			name: "not affected",
			in:   kernelInput("6.1.0-57-amd64", "6.1.192-3", k57.Name, []store.Component{k57}, i57),
			adv:  adv("linux", "CVE-2099-0001", "resolved", "0"),
			want: want{kind: NotAffected},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := tt.in
			in.Apt = NewApt(in.Apt.Lists, tt.offered)
			in.Advisories = []store.DebianAdvisory{tt.adv}
			o, ok := Debian(in)[tt.adv.Source+"\x00"+tt.adv.Advisory]
			if !ok {
				o.Kind = ""
			}
			if o.Kind != tt.want.kind || o.Finding.State != tt.want.state || o.Finding.Unconfirmed != tt.want.unconfirmed {
				t.Fatalf("got %s %s unconfirmed %q, want %+v (%+v)", o.Kind, o.Finding.State, o.Finding.Unconfirmed, tt.want, o.Finding)
			}
			if ok && !o.Kernel {
				t.Error("not marked as a kernel outcome")
			}
			if tt.want.reason != "" && (len(o.Finding.Reasons) == 0 || !strings.Contains(o.Finding.Reasons[0], tt.want.reason)) {
				t.Errorf("reasons %q, want %q", o.Finding.Reasons, tt.want.reason)
			}
			gaps := KernelGaps(in)
			checkShortForms(t, gaps)
			if len(gaps) != len(tt.gaps) {
				t.Fatalf("gaps %+v, want %q", gaps, tt.gaps)
			}
			for i := range gaps {
				if !strings.Contains(gaps[i].Detail, tt.gaps[i]) {
					t.Errorf("gap %q, want %q", gaps[i].Detail, tt.gaps[i])
				}
			}
		})
	}
}

// The running kernel's finding names the running image and the compared
// build; kernel sources never go through the package comparison, so
// linux-libc-dev 6.1.192-3 does not make a linux advisory "fixed".
func TestKernelFindingDetails(t *testing.T) {
	k56 := image("linux-image-6.1.0-56-amd64", "6.1.192-2", "linux-signed-amd64")
	in := kernelInput("6.1.0-56-amd64", "6.1.192-2", k56.Name, []store.Component{k56}, img(k56.Name, k56.Version, "6.1.0-56-amd64"))
	in.Advisories = []store.DebianAdvisory{adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3")}
	o := Debian(in)["linux\x00CVE-2099-0001"]
	if o.Kind != Vulnerable || o.Finding.Installed != "6.1.192-2" || o.Finding.Source != "linux" {
		t.Fatalf("got %+v", o)
	}
	if want := []store.FindingBinary{{Name: k56.Name, Arch: "amd64", Version: "6.1.192-2", SourceVersion: "6.1.192-2"}}; !slices.Equal(o.Finding.Binaries, want) {
		t.Errorf("binaries %+v", o.Finding.Binaries)
	}
}

// When apt offers the fix, it comes as a new image through the meta
// package: the finding names that package with its candidate, which is
// what the package-upgrade installs; the running image is not upgraded.
func TestKernelUpgradePackage(t *testing.T) {
	k57 := image("linux-image-6.1.0-57-amd64", "6.1.192-3", "linux-signed-amd64")
	meta := image("linux-image-amd64", "6.1.192-3", "linux-signed-amd64")
	in := kernelInput("6.1.0-57-amd64", "6.1.192-3", k57.Name, []store.Component{k57, meta}, img(k57.Name, k57.Version, "6.1.0-57-amd64"))
	in.Apt = NewApt(in.Apt.Lists, []model.AvailablePackage{
		available("linux-image-amd64", "amd64", model.AvailableVersion{Version: "6.1.199-1", Lists: []string{"security"}}),
		available(k57.Name, "amd64", model.AvailableVersion{Version: "6.1.192-3", Lists: []string{"main"}}),
	})
	in.Advisories = []store.DebianAdvisory{adv("linux", "CVE-2099-0001", "resolved", "6.1.199-1")}
	o := Debian(in)["linux\x00CVE-2099-0001"]
	want := []store.FindingBinary{
		{Name: k57.Name, Arch: "amd64", Version: "6.1.192-3", SourceVersion: "6.1.192-3", Candidate: "6.1.192-3"},
		{Name: "linux-image-amd64", Arch: "amd64", Version: "6.1.192-3", SourceVersion: "6.1.192+3", Candidate: "6.1.199-1"}, // linux-signed-amd64
	}
	if o.Finding.State != store.FindingFixAvailable || o.Finding.Reboot || !slices.Equal(o.Finding.Binaries, want) {
		t.Errorf("got %s reboot %v\n%+v\nwant %+v", o.Finding.State, o.Finding.Reboot, o.Finding.Binaries, want)
	}
}

// Without kernel data no kernel advisory is decided, and the gap says why.
func TestKernelUnknown(t *testing.T) {
	in := kernelInput("", "", "", nil)
	in.Kernel, in.KernelUnknown = nil, KernelUnknown
	in.Advisories = []store.DebianAdvisory{adv("linux", "CVE-2099-0001", "open", "")}
	if out := Debian(in); len(out) != 0 {
		t.Errorf("outcomes %+v", out)
	}
	if gaps := details(KernelGaps(in)); !slices.Equal(gaps, []string{"kernel unknown (kernel collector failed): kernel advisories are not matched"}) {
		t.Errorf("gaps %q", gaps)
	}
	// No kernel package at all (a container): nothing to say.
	in.Components = nil
	if gaps := KernelGaps(in); len(gaps) != 0 {
		t.Errorf("gaps without kernel packages %+v", gaps)
	}
}

// TestKernelRun: what the match state records of the running kernel for the
// where search.
func TestKernelRun(t *testing.T) {
	k := image("linux-image-6.1.0-57-amd64", "6.1.192-3", "linux-signed-amd64")
	i := img(k.Name, k.Version, "6.1.0-57-amd64")
	for _, tc := range []struct {
		name string
		in   DebianInput
		want store.KernelRun
	}{
		{"build known", kernelInput("6.1.0-57-amd64", "6.1.192-3", k.Name, []store.Component{k}, i),
			store.KernelRun{Source: "linux", Version: "6.1.192-3", Exact: true, Image: k.Name}},
		{"build unknown", kernelInput("6.1.0-57-amd64", "", k.Name, []store.Component{k}, i),
			store.KernelRun{Source: "linux", Version: "6.1.192-3", Image: k.Name}},
		{"not from a package", kernelInput("6.1.0-57-amd64", "", "", []store.Component{k}, i),
			store.KernelRun{Source: "linux", Version: "6.1.192-3", Image: k.Name,
				Unconfirmed: "the running kernel 6.1.0-57-amd64" + unconfirmedKernel + k.Name + " 6.1.192-3"}},
		{"WSL with linux-libc-dev only", kernelInput("6.6.87.2-microsoft-standard-WSL2", "", "", nil),
			store.KernelRun{Unknown: "Kernel not from Debian: kernel not checked"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := kernelOf(tc.in, Installed(tc.in.Components)).run(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("run() = %+v, want %+v", got, tc.want)
			}
		})
	}
	unknownIn := kernelInput("", "", "", []store.Component{k})
	unknownIn.Kernel, unknownIn.KernelUnknown = nil, KernelUnknown
	if got := kernelOf(unknownIn, Installed(unknownIn.Components)).run(); !reflect.DeepEqual(got, store.KernelRun{Unknown: "Kernel unknown: kernel not checked"}) {
		t.Errorf("collector failed: %+v", got)
	}
	none := baseInput()
	if got := kernelOf(none, Installed(none.Components)).run(); !reflect.DeepEqual(got, store.KernelRun{Unknown: noKernelPackage}) {
		t.Errorf("no kernel package: %+v", got)
	}
}
