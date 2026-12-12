package match

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

func inUseBy(unit string, pkgs ...string) model.ProcessGroup {
	g := model.ProcessGroup{Kind: model.WorkloadUnit, Unit: unit, Processes: 1, PackageIndex: "ok"}
	if unit == "" {
		g.Kind = model.WorkloadOther
	}
	for _, p := range pkgs {
		g.InUse = append(g.InUse, model.InUsePackage{Package: p, Files: []string{"/usr/lib/x86_64-linux-gnu/" + p}})
	}
	return g
}

// Every open finding records whether its packages are in use and whether
// they hold privileged programs; the actions lower priorities only on
// "no" for both (ADR 0010).
func TestUsage(t *testing.T) {
	tests := []struct {
		name       string
		procmaps   model.CollectorStatus
		groups     []model.ProcessGroup
		privStatus model.CollectorStatus
		privileged []model.PrivilegedFile
		want       store.Usage
	}{
		{"in use by units and other processes", "", []model.ProcessGroup{
			inUseBy("nginx.service", "libssl3:amd64", "libc6:amd64"), inUseBy("", "libssl3:amd64"), inUseBy("cron.service", "libc6:amd64"),
			{Kind: model.WorkloadContainer, ContainerID: "c1", PackageIndex: "ok", InUse: []model.InUsePackage{{Package: "openssl:amd64"}}},
		}, "", nil,
			store.Usage{InUse: store.UsageYes, By: []string{"nginx.service", "other processes"}, Privileged: store.UsageNo}},
		{"other processes named by process (no systemd unit)", "", []model.ProcessGroup{
			{Kind: model.WorkloadOther, Command: "nginx", PackageIndex: "ok", InUse: []model.InUsePackage{{Package: "libssl3:amd64"}}},
			{Kind: model.WorkloadOther, Command: "php-fpm8.2", PackageIndex: "ok", InUse: []model.InUsePackage{{Package: "libssl3:amd64"}}},
		}, "", nil,
			store.Usage{InUse: store.UsageYes, By: []string{"nginx", "php-fpm8.2"}, Privileged: store.UsageNo}},
		{"not in use (a container's copy does not count)", "", []model.ProcessGroup{
			inUseBy("cron.service", "libc6:amd64"),
			{Kind: model.WorkloadContainer, ContainerID: "c1", PackageIndex: "ok", InUse: []model.InUsePackage{{Package: "libssl3:amd64"}}},
		}, "", nil, store.Usage{InUse: store.UsageNo, Privileged: store.UsageNo}},
		{"privileged program, not running", "", nil, "", []model.PrivilegedFile{
			{Path: "/usr/bin/openssl-helper", Package: "openssl:amd64", Mode: "4755"},
			{Path: "/usr/bin/sudo", Package: "sudo:amd64", Mode: "4755"},
		}, store.Usage{InUse: store.UsageNo, Privileged: store.UsageYes, Files: []string{"/usr/bin/openssl-helper"}}},
		{"procmaps failed", model.StatusFailed, nil, "", nil,
			store.Usage{InUse: store.UsageUnknown, Privileged: store.UsageNo, Unknown: []string{"use unknown (procmaps failed)"}}},
		{"procmaps not collected", "-", nil, "", nil,
			store.Usage{InUse: store.UsageUnknown, Privileged: store.UsageNo, Unknown: []string{"use unknown (procmaps not collected)"}}},
		{"no host file index", "", []model.ProcessGroup{{Kind: model.WorkloadUnit, Unit: "x.service", PackageIndex: "unavailable"}}, "", nil,
			store.Usage{InUse: store.UsageUnknown, Privileged: store.UsageNo, Unknown: []string{"use unknown (host processes could not be mapped to packages)"}}},
		{"privileged failed", "", nil, model.StatusFailed, nil,
			store.Usage{InUse: store.UsageNo, Privileged: store.UsageUnknown, Unknown: []string{"privileged programs unknown (collector privileged failed)"}}},
		{"privileged not collected", "", nil, "-", nil,
			store.Usage{InUse: store.UsageNo, Privileged: store.UsageUnknown, Unknown: []string{"privileged programs unknown (collector privileged not collected)"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
			e.procmaps, e.processes, e.privStatus, e.privileged = tc.procmaps, tc.groups, tc.privStatus, tc.privileged
			e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2"), pkg("openssl", "openssl", "3.0.22-1~deb12u2")})
			e.match()
			f := e.wantState("CVE-2099-0001", store.FindingAffected)
			if !reflect.DeepEqual(f.Usage, tc.want) {
				t.Errorf("usage\n%+v\nwant\n%+v", f.Usage, tc.want)
			}
		})
	}
}

// A change of use updates the open finding; closing it clears its use.
func TestUsageFollowsScans(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	e.processes = []model.ProcessGroup{inUseBy("nginx.service", "libssl3:amd64")}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.match()
	if f := e.wantState("CVE-2099-0001", store.FindingFixPublished); f.Usage.InUse != store.UsageYes {
		t.Fatalf("%+v", f.Usage)
	}
	e.processes = nil
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	if r := e.match(); r.Changed != 1 {
		t.Fatalf("%+v", r)
	}
	if f := e.wantState("CVE-2099-0001", store.FindingFixPublished); f.Usage.InUse != store.UsageNo || f.Usage.By != nil {
		t.Errorf("%+v", f.Usage)
	}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	e.match()
	if f := e.wantState("CVE-2099-0001", store.FindingRemediated); !reflect.DeepEqual(f.Usage, store.Usage{}) {
		t.Errorf("closed finding keeps usage: %+v", f.Usage)
	}
}

// The match state keeps every pending restart, with or without a
// finding, and a pending reboot.
func TestPending(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm)
	e.processes = stillLoaded()
	no := false
	e.kernel = &model.Kernel{Running: "6.1.0-56-amd64", NewestInstalled: "6.1.0-57-amd64", RunningIsNewest: &no, Installed: []model.KernelImage{}}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	e.match()
	st := e.state()
	want := []store.PendingRestart{
		{Target: "bash (pid 900)", Packages: []string{"libssl3:amd64"}},
		{Target: "cron.service", Packages: []string{"libssl3:amd64"}},
	}
	if !slices.EqualFunc(st.Pending.Restarts, want, func(a, b store.PendingRestart) bool {
		return a.Target == b.Target && slices.Equal(a.Packages, b.Packages)
	}) || st.Pending.RestartUnknown != "" || st.Pending.Reboot != "kernel 6.1.0-57-amd64 installed, 6.1.0-56-amd64 running" {
		t.Errorf("pending %+v", st.Pending)
	}

	e.procmaps, e.kernel = model.StatusFailed, &model.Kernel{Running: "6.1.0-57-amd64", RebootRequired: true,
		RebootRequiredPackages: []string{"libc6"}, Installed: []model.KernelImage{}}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	e.match()
	if p := e.state().Pending; p.Restarts != nil || p.RestartUnknown != RestartUnknown || p.Reboot != "/run/reboot-required (libc6)" {
		t.Errorf("pending %+v", p)
	}
}

func TestRebootPending(t *testing.T) {
	yes := true
	if got := rebootPending(&model.Kernel{Running: "6.1.0-57-amd64", RunningIsNewest: &yes}); got != "" {
		t.Errorf("%q", got)
	}
	if got := rebootPending(&model.Kernel{RebootRequired: true}); got != "/run/reboot-required" {
		t.Errorf("%q", got)
	}
}
