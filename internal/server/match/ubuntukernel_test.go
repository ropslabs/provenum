package match

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Package names, sources and versions as noble-updates has them
// (2026-12-20): the signed image from linux-signed[-<variant>], the
// modules from the variant, the meta package from linux-meta[-<variant>]
// with the kernel's version.
func ubuntuGA(abi, upload string) []model.Package {
	v := abi + "." + upload
	return []model.Package{
		pkg("linux-image-"+abi+"-generic", "linux-signed", v),
		pkg("linux-modules-"+abi+"-generic", "linux", v),
		pkg("linux-libc-dev", "linux", v),
	}
}

func kernelImage(abi, version, flavour string) model.KernelImage {
	return model.KernelImage{Package: "linux-image-" + abi + "-" + flavour, Version: version, Release: abi + "-" + flavour}
}

// runningUbuntu is the kernel collector's view of a running Ubuntu kernel:
// uname -v begins with "#<upload>-Ubuntu".
func runningUbuntu(abi, upload, flavour string, images ...model.KernelImage) *model.Kernel {
	return &model.Kernel{Running: abi + "-" + flavour, Build: "#" + upload + "-Ubuntu SMP PREEMPT_DYNAMIC Thu Nov 20 10:00:00 UTC 2026",
		RunningPackage: "linux-image-" + abi + "-" + flavour, Installed: images}
}

func kfix(v string) store.UbuntuKernelFix { return store.UbuntuKernelFix{FixedVersion: v} }

// findingsOf returns the host's findings by source and advisory.
func (e *env) findingsOf() map[string]store.Finding {
	e.t.Helper()
	list, err := e.st.FindingsByHost(e.t.Context(), hostID)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]store.Finding{}
	for _, f := range list {
		out[f.Source+" "+f.Advisory] = f
	}
	return out
}

func TestUbuntuBuildVersion(t *testing.T) {
	for _, tc := range []struct{ running, build, want string }{
		{"6.8.0-90-generic", "#91-Ubuntu SMP PREEMPT_DYNAMIC Thu Nov 20 10:00:00 UTC 2026", "6.8.0-90.91"},
		{"6.17.0-40-generic", "#40~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC", "6.17.0-40.40~24.04.1"},
		{"6.8.0-51-generic", "#52~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2", "6.8.0-51.52~22.04.1"},
		{"6.8.0-1021-aws", "#23~22.04.1-Ubuntu SMP Tue Dec 10 16:31:58 UTC 2024", "6.8.0-1021.23~22.04.1"},
		{"6.8.0-155-lowlatency", "#155.1-Ubuntu SMP PREEMPT_DYNAMIC", "6.8.0-155.155.1"},
		{"6.8.0-1073-aws", "#79-Ubuntu SMP", "6.8.0-1073.79"},
		{"6.1.0-28-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-20)", ""},
		{"6.8.0-90-generic", "", ""},
		{"6.6.87.2-microsoft-standard-WSL2", "#1 SMP PREEMPT_DYNAMIC", ""},
	} {
		if got := ubuntuBuildVersion(tc.running, tc.build); got != tc.want {
			t.Errorf("ubuntuBuildVersion(%q, %q) = %q, want %q", tc.running, tc.build, got, tc.want)
		}
	}
}

// The GA kernel of 24.04: the variant is linux (from linux-signed), the
// running build comes from uname, and the meta package's candidate brings
// the fix. A CVE that lists other variants only has no data for linux:
// no finding opens, and an open one stays (decided 2026-12-19).
func TestUbuntuKernel(t *testing.T) {
	e := ubuntuEnv(t)
	kernel := []store.UbuntuKernelAdvisory{
		{Release: "24.04", Advisory: "CVE-2099-1001", Priority: "high", Variants: map[string]store.UbuntuKernelFix{
			"linux": kfix("6.8.0-92.93"), "linux-aws": kfix("6.8.0-1080.86")}},
		{Release: "24.04", Advisory: "CVE-2099-1002", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-88.89")}},
		{Release: "24.04", Advisory: "CVE-2099-1003", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux-aws": {}}},
		{Release: "24.04", Advisory: "CVE-2099-1004", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
		{Release: "24.04", Advisory: "CVE-2099-1004", Pro: true, Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-93.94")}},
		{Release: "24.04", Advisory: "CVE-2099-1005", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
		{Release: "24.04", Advisory: "CVE-2099-1006", Priority: "low", Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-95.96")}},
		{Release: "22.04", Advisory: "CVE-2099-1007", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
	}
	e.ubuntuFeedKernel([]string{"22.04", "24.04"}, nil, kernel)
	e.kernel = runningUbuntu("6.8.0-90", "91", "generic", kernelImage("6.8.0-90", "6.8.0-90.91", "generic"))
	pkgs := append(ubuntuGA("6.8.0-90", "91"), pkg("linux-image-generic", "linux-meta", "6.8.0-90.91"))
	meta := available("linux-image-generic", "amd64", model.AvailableVersion{Version: "6.8.0-92.93", Lists: []string{"security"}})
	e.scan(pkgs, meta)
	e.match()

	st := e.state()
	if want := (store.KernelRun{Source: "linux", Version: "6.8.0-90.91", Exact: true, Image: "linux-image-6.8.0-90-generic"}); !reflect.DeepEqual(st.Kernel, want) {
		t.Errorf("running kernel %+v, want %+v", st.Kernel, want)
	}
	// CVE-2099-1003 lists linux-aws only: no data for linux, counted in
	// the note (no alert: no finding).
	if g := slices.DeleteFunc(slices.Clone(st.Gaps), func(g store.Gap) bool { return !strings.Contains(g.Short, "ernel") }); len(g) != 1 || !g[0].Note ||
		g[0].Short != "Kernel variant not in Canonical's data for some CVEs" || !strings.Contains(g[0].Detail, "lists 1 kernel CVE in 24.04 for other kernel variants, but not for linux") {
		t.Errorf("kernel gaps: %+v", st.Gaps)
	}
	fs := e.findings()
	for _, adv := range []string{"CVE-2099-1002", "CVE-2099-1003", "CVE-2099-1007"} {
		if f, ok := fs[adv]; ok {
			t.Errorf("%s: finding %+v", adv, f)
		}
	}
	f := e.wantState("CVE-2099-1001", store.FindingFixAvailable)
	if f.Source != "linux" || f.Ecosystem != "Ubuntu:24.04" || f.Installed != "6.8.0-90.91" || f.Urgency != "high" || f.TrackerStatus != "" ||
		f.Reboot || len(f.Reasons) != 1 || f.Reasons[0] != "linux-image-generic 6.8.0-92.93 in the configured package sources; reboot needed after the upgrade" ||
		!slices.ContainsFunc(f.Binaries, func(b store.FindingBinary) bool {
			return b.Name == "linux-image-generic" && b.Candidate == "6.8.0-92.93"
		}) {
		t.Errorf("fix via the meta package: %+v", f)
	}
	f = e.wantState("CVE-2099-1004", store.FindingFixPublished)
	if !ProNotEnabled(f.Reasons[0]) || f.FixedVersion != "6.8.0-93.94" {
		t.Errorf("Pro only: %+v", f)
	}
	if !slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool { return is.Variant == store.AptEnableESM }) {
		t.Errorf("no enable-esm for a kernel fix only Ubuntu Pro has: %+v", st.Pending.AptSources)
	}
	e.wantState("CVE-2099-1005", store.FindingAffected)
	f = e.wantState("CVE-2099-1006", store.FindingFixPublished)
	if f.Reasons[0] != "the configured package sources offer linux 6.8.0-92.93 at most (linux-image-generic), older than the fix" ||
		FixCause(f.Reasons[0]) != CauseOlderInSources {
		t.Errorf("older candidate: %+v", f.Reasons)
	}

	// The next data lists CVE-2099-1005 for linux-aws only: no data for
	// linux, so the finding stays as it is. CVE-2099-1006 is gone from the
	// release: removed, as for any source.
	kernel[5].Variants = map[string]store.UbuntuKernelFix{"linux-aws": {}}
	kernel = slices.Delete(kernel, 6, 7)
	e.ubuntuFeedKernel([]string{"22.04", "24.04"}, nil, kernel)
	e.scan(pkgs, meta)
	e.match()
	e.wantState("CVE-2099-1005", store.FindingAffected)
	if f := e.wantState("CVE-2099-1006", store.FindingAdvisoryRemoved); !strings.Contains(f.Reasons[0], "by Canonical's OSV data") {
		t.Errorf("removed: %+v", f.Reasons)
	}

	// The fixed kernel installed, not running: a reboot; a live patch
	// changes nothing but the note (decided 2026-12-19).
	pkgs = append(ubuntuGA("6.8.0-92", "93"), pkg("linux-image-6.8.0-90-generic", "linux-signed", "6.8.0-90.91"),
		pkg("linux-modules-6.8.0-90-generic", "linux", "6.8.0-90.91"), pkg("linux-image-generic", "linux-meta", "6.8.0-92.93"))
	e.kernel = runningUbuntu("6.8.0-90", "91", "generic", kernelImage("6.8.0-92", "6.8.0-92.93", "generic"), kernelImage("6.8.0-90", "6.8.0-90.91", "generic"))
	e.kernel.Livepatches = []model.Livepatch{{Name: "lkp_Ubuntu_6_8_0_90_91_generic_120", Enabled: true}, {Name: "old", Enabled: false}}
	e.scan(pkgs)
	e.match()
	f = e.wantState("CVE-2099-1001", store.FindingFixAvailable)
	if !f.Reboot || f.Reasons[0] != "fixed kernel 6.8.0-92-generic (6.8.0-92.93) installed, not running: reboot needed" ||
		f.Reasons[len(f.Reasons)-1] != "Livepatch active, coverage not checked (lkp_Ubuntu_6_8_0_90_91_generic_120)" {
		t.Errorf("reboot with a live patch: %+v", f)
	}
	if f := e.wantState("CVE-2099-1004", store.FindingFixPublished); !ProNotEnabled(f.Reasons[0]) ||
		f.Reasons[len(f.Reasons)-1] != "Livepatch active, coverage not checked (lkp_Ubuntu_6_8_0_90_91_generic_120)" {
		t.Errorf("Pro only with a live patch: %+v", f.Reasons)
	}
	// No data for linux: left as it is, without the note.
	if f := e.wantState("CVE-2099-1005", store.FindingAffected); len(f.Reasons) != 0 {
		t.Errorf("no data: %+v", f.Reasons)
	}
	st = e.state()
	if !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool { return g.Short == "Livepatch active, coverage not checked" }) ||
		!reflect.DeepEqual(st.Kernel.Livepatches, []string{"lkp_Ubuntu_6_8_0_90_91_generic_120"}) {
		t.Errorf("live patch: %+v %+v", st.Gaps, st.Kernel)
	}

	// Rebooted into the fixed kernel: closed.
	e.kernel = runningUbuntu("6.8.0-92", "93", "generic", kernelImage("6.8.0-92", "6.8.0-92.93", "generic"), kernelImage("6.8.0-90", "6.8.0-90.91", "generic"))
	e.scan(pkgs)
	e.match()
	if f := e.wantState("CVE-2099-1001", store.FindingRemediated); f.Reasons[0] != "fixed version 6.8.0-92.93 or newer running" {
		t.Errorf("remediated: %+v", f.Reasons)
	}
}

// An HWE kernel whose meta package moved to the next series: the next
// kernel is of linux-hwe-7.0, and its own row decides. The signed image's
// "+1" does not hide the build. When the host then runs linux-hwe-7.0, the
// findings of linux-hwe-6.17 close as the kernel moved.
func TestUbuntuKernelNextSeries(t *testing.T) {
	e := ubuntuEnv(t)
	kernel := []store.UbuntuKernelAdvisory{
		{Release: "24.04", Advisory: "CVE-2099-2001", Priority: "high", Variants: map[string]store.UbuntuKernelFix{
			"linux-hwe-6.17": kfix("6.17.0-42.42~24.04.1"), "linux-hwe-7.0": kfix("7.0.0-41.41~24.04.1")}},
		{Release: "24.04", Advisory: "CVE-2099-2002", Priority: "high", Variants: map[string]store.UbuntuKernelFix{
			"linux-hwe-6.17": kfix("6.17.0-42.42~24.04.1")}},
		{Release: "24.04", Advisory: "CVE-2099-2003", Priority: "high", Variants: map[string]store.UbuntuKernelFix{
			"linux-hwe-6.17": kfix("6.17.0-42.42~24.04.1"), "linux-hwe-7.0": {}}},
		{Release: "24.04", Advisory: "CVE-2099-2004", Priority: "high", Variants: map[string]store.UbuntuKernelFix{
			"linux-hwe-6.17": kfix("6.17.0-40.40~24.04.1")}},
	}
	e.ubuntuFeedKernel([]string{"24.04"}, nil, kernel)
	old := []model.Package{
		pkg("linux-image-6.17.0-40-generic", "linux-signed-hwe-6.17", "6.17.0-40.40~24.04.1+1"),
		pkg("linux-modules-6.17.0-40-generic", "linux-hwe-6.17", "6.17.0-40.40~24.04.1"),
	}
	e.kernel = runningUbuntu("6.17.0-40", "40~24.04.1", "generic", kernelImage("6.17.0-40", "6.17.0-40.40~24.04.1+1", "generic"))
	meta := available("linux-image-generic-hwe-24.04", "amd64", model.AvailableVersion{Version: "7.0.0-44.44~24.04.1", Lists: []string{"security"}})
	e.scan(append(slices.Clone(old), pkg("linux-image-generic-hwe-24.04", "linux-meta-hwe-6.17", "6.17.0-40.40~24.04.1")), meta)
	e.match()
	if k := e.state().Kernel; k.Source != "linux-hwe-6.17" || k.Version != "6.17.0-40.40~24.04.1" || !k.Exact {
		t.Errorf("running kernel: %+v", k)
	}
	if f := e.wantState("CVE-2099-2001", store.FindingFixAvailable); f.Reasons[0] !=
		"linux-image-generic-hwe-24.04 7.0.0-44.44~24.04.1 (linux-hwe-7.0, fixed in 7.0.0-41.41~24.04.1) in the configured package sources; reboot needed after the upgrade" {
		t.Errorf("next series has the fix: %+v", f.Reasons)
	}
	if f := e.wantState("CVE-2099-2002", store.FindingFixPublished); !strings.Contains(f.Reasons[0], "linux-hwe-7.0 7.0.0-44.44~24.04.1 (linux-image-generic-hwe-24.04), "+
		"which Canonical's data does not list for this advisory: whether it has the fix is unknown") {
		t.Errorf("next series not listed: %+v", f.Reasons)
	}
	if f := e.wantState("CVE-2099-2003", store.FindingFixPublished); !strings.HasSuffix(f.Reasons[0], "(linux-image-generic-hwe-24.04), which has no fix yet") {
		t.Errorf("next series unfixed: %+v", f.Reasons)
	}
	if f, ok := e.findings()["CVE-2099-2004"]; ok {
		t.Errorf("fixed in the running build: %+v", f)
	}

	// Running linux-hwe-7.0; linux-hwe-6.17 is still installed.
	e.kernel = runningUbuntu("7.0.0-44", "44~24.04.1", "generic", kernelImage("7.0.0-44", "7.0.0-44.44~24.04.1", "generic"),
		kernelImage("6.17.0-40", "6.17.0-40.40~24.04.1+1", "generic"))
	e.scan(append(slices.Clone(old), pkg("linux-image-7.0.0-44-generic", "linux-signed-hwe-7.0", "7.0.0-44.44~24.04.1"),
		pkg("linux-modules-7.0.0-44-generic", "linux-hwe-7.0", "7.0.0-44.44~24.04.1"),
		pkg("linux-image-generic-hwe-24.04", "linux-meta-hwe-7.0", "7.0.0-44.44~24.04.1")))
	e.match()
	fs := e.findingsOf()
	for _, adv := range []string{"CVE-2099-2001", "CVE-2099-2002", "CVE-2099-2003"} {
		if f := fs["linux-hwe-6.17 "+adv]; f.State != store.FindingPackageRemoved || f.Reasons[0] != "running kernel moved to linux-hwe-7.0" {
			t.Errorf("%s of linux-hwe-6.17: %+v", adv, f)
		}
	}
	if f := fs["linux-hwe-7.0 CVE-2099-2003"]; f.State != store.FindingAffected {
		t.Errorf("CVE-2099-2003 of linux-hwe-7.0: %+v", f)
	}
	if _, ok := fs["linux-hwe-7.0 CVE-2099-2001"]; ok {
		t.Error("CVE-2099-2001 is fixed in the running linux-hwe-7.0")
	}
	if !slices.ContainsFunc(e.state().Gaps, func(g store.Gap) bool { return g.Short == "Installed kernel linux-hwe-6.17 not running: not checked" }) {
		t.Errorf("gaps: %+v", e.state().Gaps)
	}
}

// What leaves an Ubuntu kernel unmatched or its findings open: a variant
// Canonical lists nothing for, a build uname does not tell, a kernel not
// from a package. Never up to date.
func TestUbuntuKernelGaps(t *testing.T) {
	kernel := []store.UbuntuKernelAdvisory{{Release: "24.04", Advisory: "CVE-2099-3001", Priority: "high",
		Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-92.93")}}}
	for _, tc := range []struct {
		name   string
		kernel *model.Kernel
		pkgs   []model.Package
		short  string
		finds  bool
	}{
		{"variant without data", runningUbuntu("6.8.0-1030", "35", "gke", kernelImage("6.8.0-1030", "6.8.0-1030.35", "gke")),
			[]model.Package{pkg("linux-image-6.8.0-1030-gke", "linux-signed-gke", "6.8.0-1030.35"), pkg("linux-modules-6.8.0-1030-gke", "linux-gke", "6.8.0-1030.35")},
			"No vulnerability data for kernel linux-gke", false},
		{"build unknown", &model.Kernel{Running: "6.8.0-90-generic", RunningPackage: "linux-image-6.8.0-90-generic",
			Installed: []model.KernelImage{kernelImage("6.8.0-90", "6.8.0-90.91", "generic")}},
			ubuntuGA("6.8.0-90", "91"), "Kernel build unknown: fixed kernel findings stay open", true},
		{"WSL", &model.Kernel{Running: "6.6.87.2-microsoft-standard-WSL2", Installed: []model.KernelImage{}},
			ubuntuGA("6.8.0-90", "91"), "Kernel not from Ubuntu: kernel not checked", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := ubuntuEnv(t)
			e.ubuntuFeedKernel([]string{"24.04"}, nil, kernel)
			e.kernel = tc.kernel
			e.scan(tc.pkgs)
			e.match()
			st := e.state()
			if !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool { return g.Short == tc.short }) {
				t.Errorf("gaps: %+v", st.Gaps)
			}
			if _, ok := e.findings()["CVE-2099-3001"]; ok != tc.finds {
				t.Errorf("finding: %v, want %v", ok, tc.finds)
			}
		})
	}
}

// kevFeed imports a generation of CISA KEV.
func (e *env) kevFeed(cves ...string) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, feeds.KEVFeed)
	if err != nil {
		e.t.Fatal(err)
	}
	var entries []store.KEVEntry
	for _, c := range cves {
		entries = append(entries, store.KEVEntry{CVE: c, DateAdded: "2026-12-01"})
	}
	if err := e.st.InsertKEV(ctx, gen, entries); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.CommitFeedImport(ctx, store.FeedState{Name: feeds.KEVFeed, Gen: gen, LastSuccess: e.now, LastChange: e.now, Records: int64(len(cves))}, nil); err != nil {
		e.t.Fatal(err)
	}
}

// epssFeed imports a generation of EPSS scores ("CVE=score").
func (e *env) epssFeed(scores map[string]float64) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, feeds.EPSSFeed)
	if err != nil {
		e.t.Fatal(err)
	}
	var rows []store.EPSSScore
	for c, v := range scores {
		rows = append(rows, store.EPSSScore{CVE: c, EPSS: v, Percentile: v})
	}
	if err := e.st.InsertEPSS(ctx, gen, rows); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.CommitFeedImport(ctx, store.FeedState{Name: feeds.EPSSFeed, Gen: gen, LastSuccess: e.now, LastChange: e.now, Records: int64(len(rows))}, nil); err != nil {
		e.t.Fatal(err)
	}
}

// A CVE that does not list the running kernel's variant has no data for
// it. One that would be an alert (CISA KEV, watchlist, EPSS at or above
// the threshold) is to check (maintainer, 2026-12-20): an unconfirmed
// finding and a gap, never fixed. The others only count in a note on the
// host. A CVE that lists the variant is matched as usual; one that is no
// longer an alert closes.
func TestUbuntuKernelAlertWithoutVariant(t *testing.T) {
	e := ubuntuEnv(t)
	kernel := []store.UbuntuKernelAdvisory{
		{Release: "24.04", Advisory: "CVE-2099-4001", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-92.93"), "linux-gke": kfix("6.8.0-1032.37")}},
		{Release: "24.04", Advisory: "CVE-2099-4002", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": kfix("6.8.0-92.93")}},
		{Release: "24.04", Advisory: "CVE-2099-4003", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
		{Release: "22.04", Advisory: "CVE-2099-4004", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
		{Release: "24.04", Advisory: "CVE-2099-4005", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
		{Release: "24.04", Advisory: "CVE-2099-4006", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
		{Release: "24.04", Advisory: "CVE-2099-4007", Priority: "medium", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
	}
	e.ubuntuFeedKernel([]string{"22.04", "24.04"}, nil, kernel)
	e.kevFeed("CVE-2099-4001", "CVE-2099-4002", "CVE-2099-4004")
	e.epssFeed(map[string]float64{"CVE-2099-4005": 0.62, "CVE-2099-4006": 0.31})
	watched := map[string]bool{"CVE-2099-4007": true}
	epssMin := 0.5
	e.m.o.Alerts = func(context.Context) (AlertCriteria, error) {
		return AlertCriteria{EPSSMin: epssMin, Watched: func(f store.Finding) bool { return watched[f.Advisory] }}, nil
	}
	e.kernel = runningUbuntu("6.8.0-1030", "35", "gke", kernelImage("6.8.0-1030", "6.8.0-1030.35", "gke"))
	pkgs := []model.Package{pkg("linux-image-6.8.0-1030-gke", "linux-signed-gke", "6.8.0-1030.35"), pkg("linux-modules-6.8.0-1030-gke", "linux-gke", "6.8.0-1030.35")}
	e.scan(pkgs)
	e.match()
	fs := e.findings()
	if f := fs["CVE-2099-4001"]; f.State != store.FindingFixPublished || f.Unconfirmed != "" {
		t.Errorf("listed for linux-gke: %+v", f)
	}
	// In KEV, above the EPSS threshold, watched: to check.
	for _, adv := range []string{"CVE-2099-4002", "CVE-2099-4005", "CVE-2099-4007"} {
		f := fs[adv]
		if f.State != store.FindingAffected || f.Source != "linux-gke" || f.Unconfirmed != "no data for kernel variant linux-gke in 24.04: Canonical lists this CVE for other kernel variants only" ||
			!NoVariantData(f.Unconfirmed) || UnconfirmedCause(f.Unconfirmed) != UnconfirmedNoVariantData || !slices.Contains(f.Usage.By, store.UsageRunningKernel) {
			t.Errorf("%s without data for linux-gke: %+v", adv, f)
		}
	}
	// No alert (EPSS below the threshold, nothing at all); another release.
	for _, adv := range []string{"CVE-2099-4003", "CVE-2099-4004", "CVE-2099-4006"} {
		if f, ok := fs[adv]; ok {
			t.Errorf("%s: %+v", adv, f)
		}
	}
	st := e.state()
	if !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool {
		return g.Short == "Kernel vulnerabilities to check" && !g.Note &&
			strings.Contains(g.Detail, "linux-gke in 24.04 for CVE-2099-4002, CVE-2099-4005, CVE-2099-4007, which would be alerts")
	}) || !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool {
		return g.Short == "Kernel variant not in Canonical's data for some CVEs" && g.Note && strings.Contains(g.Detail, "lists 2 kernel CVEs in 24.04")
	}) {
		t.Errorf("gaps: %+v", st.Gaps)
	}

	// No longer alerts: out of KEV, the EPSS class off (or stale), off the
	// watchlist. Closed, not fixed, and only the note is left.
	e.kevFeed("CVE-2099-4001")
	epssMin, watched = 0, nil
	e.scan(pkgs)
	e.match()
	for _, adv := range []string{"CVE-2099-4002", "CVE-2099-4005", "CVE-2099-4007"} {
		if f := e.wantState(adv, store.FindingAdvisoryRemoved); f.Reasons[0] != reasonNoLongerAlert {
			t.Errorf("%s no longer an alert: %+v", adv, f.Reasons)
		}
	}
	st = e.state()
	if slices.ContainsFunc(st.Gaps, func(g store.Gap) bool { return g.Short == "Kernel vulnerabilities to check" }) ||
		!slices.ContainsFunc(st.Gaps, func(g store.Gap) bool { return g.Note && strings.Contains(g.Detail, "lists 5 kernel CVEs in 24.04") }) {
		t.Errorf("gaps: %+v", st.Gaps)
	}
}

// An HWE kernel on 22.04: the build keeps the "~22.04.1" of uname -v, so it
// equals the fixed version Canonical gives for linux-hwe-6.8 in 22.04
// (6.8.0-51.52~22.04.1 sorts below 6.8.0-51.52) and the next upload is
// newer.
func TestUbuntuKernelHWEJammy(t *testing.T) {
	e := ubuntuEnv(t)
	e.release = "jammy"
	e.os = &model.OSRelease{ID: "ubuntu", VersionID: "22.04", VersionCodename: "jammy", PrettyName: "Ubuntu 22.04.5 LTS"}
	kernel := []store.UbuntuKernelAdvisory{
		{Release: "22.04", Advisory: "CVE-2099-5001", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux-hwe-6.8": kfix("6.8.0-51.52~22.04.1")}},
		{Release: "22.04", Advisory: "CVE-2099-5002", Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux-hwe-6.8": kfix("6.8.0-52.53~22.04.1")}},
	}
	e.ubuntuFeedKernel([]string{"22.04"}, nil, kernel)
	e.kernel = runningUbuntu("6.8.0-51", "52~22.04.1", "generic", kernelImage("6.8.0-51", "6.8.0-51.52~22.04.1", "generic"))
	e.scan([]model.Package{pkg("linux-image-6.8.0-51-generic", "linux-signed-hwe-6.8", "6.8.0-51.52~22.04.1"),
		pkg("linux-modules-6.8.0-51-generic", "linux-hwe-6.8", "6.8.0-51.52~22.04.1")})
	e.match()
	if k := e.state().Kernel; k.Source != "linux-hwe-6.8" || k.Version != "6.8.0-51.52~22.04.1" || !k.Exact {
		t.Errorf("running kernel: %+v", k)
	}
	if f, ok := e.findings()["CVE-2099-5001"]; ok {
		t.Errorf("fixed in the running build: %+v", f)
	}
	if f := e.wantState("CVE-2099-5002", store.FindingFixPublished); f.Ecosystem != "Ubuntu:22.04" || f.Installed != "6.8.0-51.52~22.04.1" {
		t.Errorf("newer fix: %+v", f)
	}
}
