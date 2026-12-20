package upgradelog

import (
	"reflect"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

func at(s string) time.Time {
	t, err := time.Parse(time.DateTime, s)
	if err != nil {
		panic(err)
	}
	return t
}

// The history of a host upgraded twice: libssl3 on 2026-07-01 and
// 2026-12-01 (the second a reinstall of nothing new for libc6), libcap2
// with a binNMU. Times are when the files were unpacked.
var history = &model.PackageLog{Since: at("2026-06-01 06:00:00"), Upgrades: []model.PackageUpgrade{
	{Time: at("2026-07-01 10:00:07"), Package: "libssl3:amd64", From: "3.0.16-1~deb12u1", To: "3.0.17-1~deb12u2"},
	{Time: at("2026-07-01 10:00:09"), Package: "libcap2:amd64", From: "1:2.66-4+b1", To: "1:2.66-4+deb12u3+b1"},
	{Time: at("2026-12-01 05:00:02"), Package: "libssl3:amd64", From: "3.0.17-1~deb12u2", To: "3.0.17-1~deb12u3"},
	{Time: at("2026-12-01 05:00:03"), Package: "libc6:amd64", From: "2.36-9+deb12u13", To: "2.36-9+deb12u13"},
	{Time: at("2026-12-01 05:00:04"), Package: "gcc:amd64", From: "4:12.2.0-3", To: "4:12.2.0-4"},
}}

var installed = map[string]Installed{
	"libssl3:amd64": {Version: "3.0.17-1~deb12u3", SourceVersion: "3.0.17-1~deb12u3"},
	"libcap2:amd64": {Version: "1:2.66-4+deb12u3+b1", SourceVersion: "1:2.66-4+deb12u3"},
	"libc6:amd64":   {Version: "2.36-9+deb12u13", SourceVersion: "2.36-9+deb12u13"},
	"gcc:amd64":     {Version: "4:12.2.0-4", SourceVersion: "1.204"}, // gcc-defaults
}

func lookup(ref string) (Installed, bool) {
	i, ok := installed[ref]
	return i, ok
}

// unit is nginx.service with processes mapping deleted files of pkg.
func unit(pkg string, procs ...model.RestartNeeded) model.ProcessGroup {
	for i := range procs {
		procs[i].DeletedFiles = []model.DeletedFile{{Path: "/usr/lib/x86_64-linux-gnu/" + pkg, Package: pkg}}
	}
	return model.ProcessGroup{Kind: model.WorkloadUnit, Unit: "nginx.service", PackageIndex: "ok", RestartNeeded: procs}
}

func TestFromLog(t *testing.T) {
	ok := Log{History: history}
	for _, tc := range []struct {
		name   string
		groups []model.ProcessGroup
		log    Log
		want   map[string]Loaded
	}{
		{
			name:   "started before both upgrades: the version the first replaced",
			groups: []model.ProcessGroup{unit("libssl3:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-06-15 08:00:00")})},
			log:    ok,
			want:   map[string]Loaded{"libssl3:amd64": {Version: "3.0.16-1~deb12u1", SourceVersion: "3.0.16-1~deb12u1"}},
		},
		{
			name:   "started between them: the version the second replaced",
			groups: []model.ProcessGroup{unit("libssl3:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-07-01 10:00:08")})},
			log:    ok,
			want:   map[string]Loaded{"libssl3:amd64": {Version: "3.0.17-1~deb12u2", SourceVersion: "3.0.17-1~deb12u2"}},
		},
		{
			name: "started within the second the files were unpacked: counts as before",
			groups: []model.ProcessGroup{unit("libssl3:amd64",
				model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-07-01 10:00:07").Add(400 * time.Millisecond)})},
			log:  ok,
			want: map[string]Loaded{"libssl3:amd64": {Version: "3.0.16-1~deb12u1", SourceVersion: "3.0.16-1~deb12u1"}},
		},
		{
			name: "the process that started first decides (oldest version)",
			groups: []model.ProcessGroup{
				unit("libssl3:amd64", model.RestartNeeded{PID: 900, Comm: "nginx", Start: at("2026-08-01 00:00:00")}),
				{Kind: model.WorkloadOther, Command: "cron", PackageIndex: "ok", RestartNeeded: []model.RestartNeeded{{PID: 160, Comm: "cron",
					Start: at("2026-06-02 00:00:00"), DeletedFiles: []model.DeletedFile{{Package: "libssl3:amd64"}}}}},
			},
			log:  ok,
			want: map[string]Loaded{"libssl3:amd64": {Version: "3.0.16-1~deb12u1", SourceVersion: "3.0.16-1~deb12u1"}},
		},
		{
			name: "one process with an unknown start: unknown (it may have started first)",
			groups: []model.ProcessGroup{unit("libssl3:amd64",
				model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-06-15 08:00:00")}, model.RestartNeeded{PID: 813, Comm: "nginx"})},
			log:  ok,
			want: map[string]Loaded{"libssl3:amd64": {Unknown: "start of nginx (pid 813) unknown"}},
		},
		{
			name:   "binNMU: the source version without +bN",
			groups: []model.ProcessGroup{unit("libcap2:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-06-15 08:00:00")})},
			log:    ok,
			want:   map[string]Loaded{"libcap2:amd64": {Version: "1:2.66-4+b1", SourceVersion: "1:2.66-4"}},
		},
		{
			name:   "a reinstall of the same version: known, the version installed",
			groups: []model.ProcessGroup{unit("libc6:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-11-01 00:00:00")})},
			log:    ok,
			want:   map[string]Loaded{"libc6:amd64": {Version: "2.36-9+deb12u13", SourceVersion: "2.36-9+deb12u13"}},
		},
		{
			name:   "binary versioned apart from its source",
			groups: []model.ProcessGroup{unit("gcc:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-11-01 00:00:00")})},
			log:    ok,
			want:   map[string]Loaded{"gcc:amd64": {Unknown: "source version of gcc 4:12.2.0-3 unknown (its binary and source versions differ)"}},
		},
		{
			name:   "started after the last upgrade logged",
			groups: []model.ProcessGroup{unit("libssl3:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-12-02 00:00:00")})},
			log:    ok,
			want:   map[string]Loaded{"libssl3:amd64": {Unknown: "no upgrade of libssl3 since nginx (pid 812) started (2026-12-02 00:00 UTC) in /var/log/dpkg.log"}},
		},
		{
			name:   "the log starts after the process",
			groups: []model.ProcessGroup{unit("libssl3:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-03-01 00:00:00")})},
			log:    ok,
			want: map[string]Loaded{"libssl3:amd64": {
				Unknown: "/var/log/dpkg.log starts 2026-06-01 06:00 UTC, after nginx (pid 812) started (2026-03-01 00:00 UTC)"}},
		},
		{
			name:   "no log",
			groups: []model.ProcessGroup{unit("libssl3:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-03-01 00:00:00")})},
			log:    Log{History: &model.PackageLog{Upgrades: []model.PackageUpgrade{}}},
			want:   map[string]Loaded{"libssl3:amd64": {Unknown: "no /var/log/dpkg.log"}},
		},
		{
			name:   "no history in the snapshot",
			groups: []model.ProcessGroup{unit("libssl3:amd64", model.RestartNeeded{PID: 812, Comm: "nginx", Start: at("2026-06-15 08:00:00")})},
			log:    LogOf([]model.CollectorRun{{Name: "procmaps", Status: model.StatusOK}}, nil),
			want:   map[string]Loaded{"libssl3:amd64": {Unknown: "upgrade history not collected (older collector)"}},
		},
		{
			name: "container processes are left out",
			groups: []model.ProcessGroup{{Kind: model.WorkloadContainer, ContainerID: "c0ffee", PackageIndex: "ok",
				RestartNeeded: []model.RestartNeeded{{PID: 4510, Start: at("2026-06-15 08:00:00"), DeletedFiles: []model.DeletedFile{{Package: "libssl3:amd64"}}}}}},
			log:  ok,
			want: map[string]Loaded{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromLog(tc.groups, tc.log, lookup); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestLogOf(t *testing.T) {
	h := &model.PackageLog{Upgrades: []model.PackageUpgrade{}}
	for _, tc := range []struct {
		runs []model.CollectorRun
		want Log
	}{
		{[]model.CollectorRun{{Name: Collector, Status: model.StatusOK}}, Log{History: h}},
		{[]model.CollectorRun{{Name: Collector, Status: model.StatusFailed}}, Log{Unknown: "upgrade history unknown (dpkglog failed)"}},
		{[]model.CollectorRun{{Name: Collector, Status: model.StatusSkipped}}, Log{Unknown: "upgrade history unknown (dpkglog skipped)"}},
		{nil, Log{Unknown: "upgrade history not collected (older collector)"}},
	} {
		if got := LogOf(tc.runs, h); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v: got %+v, want %+v", tc.runs, got, tc.want)
		}
	}
}

func TestWithoutBinNMU(t *testing.T) {
	for in, want := range map[string]string{
		"5.2.15-2+b13":        "5.2.15-2",
		"1:2.66-4+deb12u3+b1": "1:2.66-4+deb12u3",
		"1.0+b":               "1.0+b",
		"1.0+bpo1":            "1.0+bpo1",
		"2.36-9":              "2.36-9",
	} {
		if got := withoutBinNMU(in); got != want {
			t.Errorf("withoutBinNMU(%q) = %q, want %q", in, got, want)
		}
	}
}
