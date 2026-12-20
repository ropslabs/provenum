package collect

import (
	"context"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

const ctID = "e69d5f90d88cf6b3282cd42a52c3b78940b6ee16466e0ee90e0556628e434e29"

// Maps lines follow the real format (padding included), see proc_pid_maps(5).
func mapsLines(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func fakeProc() fstest.MapFS {
	link := func(target string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
	}
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	return fstest.MapFS{
		// proc_stat(5): btime is the boot time in seconds since the epoch
		// (2026-12-20 08:00:00 UTC).
		"stat": file("cpu  4705 356 584 3699 23 23 0 0 0 0\nintr 114930548 113199788 3 0\nbtime 1797753600\nprocesses 4242\n"),
		// PID 1: systemd in init.scope
		"1/exe":    link("/usr/lib/systemd/systemd"),
		"1/comm":   file("systemd\n"),
		"1/cgroup": file("0::/init.scope\n"),
		"1/maps": {Data: mapsLines(
			"55d0c0a00000-55d0c0a20000 r--p 00000000 08:30 1001                       /usr/lib/systemd/systemd",
			"55d0c0a20000-55d0c0a80000 r-xp 00020000 08:30 1001                       /usr/lib/systemd/systemd",
			"7b08d7c28000-7b08d7db1000 r-xp 00028000 08:30 41776                      /usr/lib/x86_64-linux-gnu/libc.so.6",
			"7ffd1e3f0000-7ffd1e3f2000 r-xp 00000000 00:00 0                          [vdso]",
		)},
		// PID 160: cron still maps the old libssl replaced by an upgrade -> restart needed
		"160/exe":    link("/usr/sbin/cron"),
		"160/comm":   file("cron\n"),
		"160/cgroup": file("0::/system.slice/cron.service\n"),
		"160/stat":   stat(160, "cron", 1, 360_050), // 3600.5 s after boot
		"160/maps": {Data: mapsLines(
			"5600aa000000-5600aa010000 r-xp 00002000 08:30 2001                       /usr/sbin/cron",
			"7b08d7c28000-7b08d7db1000 r-xp 00028000 08:30 41776                      /usr/lib/x86_64-linux-gnu/libc.so.6",
			"7b08d8000000-7b08d8100000 r-xp 00040000 08:30 3001                       /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)",
			"7b08d9000000-7b08d9001000 rw-p 00000000 08:30 3002                       /var/lib/data.db",
		)},
		// PID 161: a second cron process (same unit, aggregated)
		"161/exe":    link("/usr/sbin/cron"),
		"161/comm":   file("cron\n"),
		"161/cgroup": file("0::/system.slice/cron.service\n"),
		"161/maps":   {Data: mapsLines("5600aa000000-5600aa010000 r-xp 00002000 08:30 2001 /usr/sbin/cron")},
		// PID 4510: nginx inside a container; paths resolve against the container's index
		"4510/exe":    link("/usr/sbin/nginx"),
		"4510/comm":   file("nginx\n"),
		"4510/cgroup": file("0::/system.slice/docker-" + ctID + ".scope\n"),
		"4510/maps": {Data: mapsLines(
			"5600bb000000-5600bb100000 r-xp 00010000 00:5e 9001                       /usr/sbin/nginx",
			"7f0000000000-7f0000100000 r-xp 00040000 00:5e 9002                       /usr/lib/x86_64-linux-gnu/libssl.so.3",
		)},
		// PID 4600: process in an unknown container without index
		"4600/exe":    link("/app/server"),
		"4600/cgroup": file("0::/docker/" + strings.Repeat("a", 64) + "\n"),
		"4600/maps":   {Data: mapsLines("5600cc000000-5600cc100000 r-xp 00000000 00:5f 1 /app/server")},
		// PID 2000: user session with an unowned binary, a JIT memfd and a path with spaces
		"2000/exe":    link("/usr/local/bin/tool"),
		"2000/comm":   file("tool\n"),
		"2000/cgroup": file("0::/user.slice/user-1000.slice/session-3.scope\n"),
		"2000/maps": {Data: mapsLines(
			"5600dd000000-5600dd100000 r-xp 00000000 08:30 4001                       /usr/local/bin/tool",
			"7f1000000000-7f1000100000 r-xp 00000000 00:01 4002                       /memfd:doublemapper (deleted)",
			"7f2000000000-7f2000100000 r-xp 00000000 08:30 4003                       /opt/My App/lib.so",
		)},
		// PID 3000: cgroup v1 host (name=systemd hierarchy)
		"3000/exe":    link("/usr/sbin/cron"),
		"3000/cgroup": file("12:cpu,cpuacct:/\n1:name=systemd:/system.slice/cron.service\n"),
		"3000/maps":   {Data: mapsLines("5600aa000000-5600aa010000 r-xp 00002000 08:30 2001 /usr/sbin/cron (deleted)")},
		// PID 4000: no cgroup attribution (e.g. inside a container namespace)
		"4000/exe":    link("/usr/bin/bash"),
		"4000/cgroup": file("0::/\n"),
		"4000/maps":   {Data: mapsLines("5600ee000000-5600ee100000 r-xp 00000000 08:30 5001 /usr/bin/bash")},
		// PID 4001, 4002: nginx without a unit (host without systemd), grouped by name
		"4001/exe":    link("/usr/sbin/nginx"),
		"4001/comm":   file("nginx\n"),
		"4001/cgroup": file("0::/\n"),
		"4001/maps":   {Data: mapsLines("5600ff000000-5600ff100000 r-xp 00000000 08:30 6001 /usr/sbin/nginx")},
		"4002/exe":    link("/usr/sbin/nginx"),
		"4002/comm":   file("nginx\n"),
		"4002/cgroup": file("0::/\n"),
		"4002/maps":   {Data: mapsLines("5600ff000000-5600ff100000 r-xp 00000000 08:30 6001 /usr/sbin/nginx")},
		// PID 2: kernel thread (no exe link)
		"2/comm":   file("kthreadd\n"),
		"2/cgroup": file("0::/\n"),
		"2/maps":   file(""),
		// non-pid entries
		"self":    link("9999"), // the collector; not in this listing (TestProcMapsLeavesOutScan)
		"meminfo": file("MemTotal: 1 kB\n"),
	}
}

func hostIndex(t *testing.T) *FileIndex {
	t.Helper()
	fsys := fstest.MapFS{
		"var/lib/dpkg/info/systemd.list":     {Data: []byte("/usr/lib/systemd/systemd\n")},
		"var/lib/dpkg/info/libc6:amd64.list": {Data: []byte("/usr/lib/x86_64-linux-gnu/libc.so.6\n")},
		"var/lib/dpkg/info/cron.list":        {Data: []byte("/usr/sbin/cron\n")},
		"var/lib/dpkg/info/libssl3.list":     {Data: []byte("/usr/lib/x86_64-linux-gnu/libssl.so.3\n")},
		"var/lib/dpkg/info/bash.list":        {Data: []byte("/usr/bin/bash\n")},
		"var/lib/dpkg/info/nginx.list":       {Data: []byte("/usr/sbin/nginx\n")},
	}
	pkgs := []model.Package{
		{Name: "systemd", Arch: "amd64", Status: "installed"}, {Name: "libc6", Arch: "amd64", Status: "installed"},
		{Name: "cron", Arch: "amd64", Status: "installed"}, {Name: "libssl3", Arch: "amd64", Status: "installed"},
		{Name: "bash", Arch: "amd64", Status: "installed"}, {Name: "nginx", Arch: "amd64", Status: "installed"},
	}
	ix, err := BuildFileIndex(fsys, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func TestProcMaps(t *testing.T) {
	ubuntu := fixtureDeps(t, "ubuntu-24.04")
	ctIndex := as[*DpkgFilesResult](t, ubuntu["dpkgfiles"]).Index
	run := &Run{results: map[string]Result{
		"dpkgfiles":     &DpkgFilesResult{Index: hostIndex(t)},
		"containerpkgs": &ContainerPkgsResult{Indexes: map[string]*FileIndex{ctID: ctIndex}},
	}}
	res, err := ProcMapsCollector{Proc: fakeProc()}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	groups := map[string]model.ProcessGroup{}
	var order []string
	for _, g := range s.Processes {
		k := g.Kind + ":" + g.Unit + g.ContainerID + g.Command
		groups[k] = g
		order = append(order, g.Kind)
	}
	if len(groups) != 7 {
		t.Fatalf("groups: %+v", s.Processes)
	}
	if strings.Join(order, ",") != "unit,unit,unit,container,container,other,other" {
		t.Errorf("order: %v", order)
	}

	cron := groups["unit:cron.service"]
	if cron.Processes != 3 || cron.PackageIndex != "ok" {
		t.Errorf("cron: %+v", cron)
	}
	wantInUse := []model.InUsePackage{
		{Package: "cron:amd64", Files: []string{"/usr/sbin/cron"}},
		{Package: "libc6:amd64", Files: []string{"/usr/lib/x86_64-linux-gnu/libc.so.6"}},
	}
	if !reflect.DeepEqual(cron.InUse, wantInUse) {
		t.Errorf("cron in use: %+v", cron.InUse)
	}
	wantRestart := []model.RestartNeeded{
		{PID: 160, Comm: "cron", Start: time.Date(2026, 12, 20, 9, 0, 0, 500_000_000, time.UTC),
			DeletedFiles: []model.DeletedFile{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3:amd64"}}},
		{PID: 3000, DeletedFiles: []model.DeletedFile{{Path: "/usr/sbin/cron", Package: "cron:amd64"}}},
	}
	if !reflect.DeepEqual(cron.RestartNeeded, wantRestart) {
		t.Errorf("restart needed: %+v", cron.RestartNeeded)
	}
	if init := groups["unit:init.scope"]; len(init.InUse) != 2 || len(init.RestartNeeded) != 0 {
		t.Errorf("init: %+v", init)
	}

	session := groups["unit:session-3.scope"]
	if !reflect.DeepEqual(session.UnownedFiles, []string{"/opt/My App/lib.so", "/usr/local/bin/tool"}) {
		t.Errorf("unowned (paths with spaces kept): %+v", session.UnownedFiles)
	}
	if len(session.RestartNeeded) != 0 {
		t.Errorf("memfd must not count as restart needed: %+v", session.RestartNeeded)
	}

	ct := groups["container:"+ctID]
	if ct.PackageIndex != "ok" || len(ct.InUse) != 2 || ct.InUse[0].Package != "libssl3t64:amd64" || ct.InUse[1].Package != "nginx:amd64" {
		t.Errorf("container resolved against its own index: %+v", ct)
	}
	if unknown := groups["container:"+strings.Repeat("a", 64)]; unknown.PackageIndex != "unavailable" || unknown.InUse != nil || unknown.Processes != 1 {
		t.Errorf("unknown container: %+v", unknown)
	}
	if other := groups["other:"]; other.Processes != 1 || other.InUse[0].Package != "bash:amd64" {
		t.Errorf("other without a process name: %+v", other)
	}
	if nginx := groups["other:nginx"]; nginx.Processes != 2 || len(nginx.InUse) != 1 || nginx.InUse[0].Package != "nginx:amd64" {
		t.Errorf("other processes named nginx: %+v", nginx)
	}
	if len(run.warnings()) != 0 {
		t.Errorf("warnings %v", run.warnings())
	}

	// The attribution the groups are built from (ADR 0017), per process.
	procs := map[int]Process{}
	for _, p := range as[*ProcMapsResult](t, res).Processes {
		procs[p.PID] = p
	}
	if p := procs[160]; p.Unit != "cron.service" || !p.Indexed ||
		!reflect.DeepEqual(p.Packages(), []string{"cron:amd64", "libc6:amd64", "libssl3:amd64"}) ||
		!reflect.DeepEqual(p.Replaced(), []string{"libssl3:amd64"}) || p.Start.IsZero() {
		t.Errorf("cron (pid 160): %+v", p)
	}
	if p := procs[4510]; p.ContainerID != ctID || !reflect.DeepEqual(p.Packages(), []string{"libssl3t64:amd64", "nginx:amd64"}) {
		t.Errorf("nginx in the container (pid 4510): %+v", p)
	}
	if p := procs[4600]; p.Indexed || p.Packages() != nil || len(p.Files) != 1 {
		t.Errorf("container without an index (pid 4600): %+v", p)
	}
	if p := procs[2000]; p.Replaced() != nil {
		t.Errorf("a deleted memfd is no package (pid 2000): %+v", p.Replaced())
	}
}

// Without /proc/stat's btime, start times are unknown, with a warning;
// the rest is unchanged.
func TestProcMapsWithoutBootTime(t *testing.T) {
	proc := fakeProc()
	delete(proc, "stat")
	run := &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: hostIndex(t)}}}
	res, err := ProcMapsCollector{Proc: proc}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range as[*ProcMapsResult](t, res).Processes {
		if !p.Start.IsZero() {
			t.Errorf("pid %d: start %v without a boot time", p.PID, p.Start)
		}
	}
	if w := run.warnings(); len(w) != 1 || !strings.Contains(w[0], "boot time unavailable") {
		t.Errorf("warnings: %v", w)
	}
}

func TestCommName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"nginx\n", "nginx"},
		{"php-fpm8.2\n", "php-fpm8.2"},
		{"evil\x1b[31m\n", "evil?[31m"},
		{"bad\xffutf8\n", "bad?utf8"},
		{"\n", ""},
		{strings.Repeat("x", 100), strings.Repeat("x", maxCommLen)},
	} {
		if got := commName([]byte(tc.in)); got != tc.want {
			t.Errorf("commName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Beyond maxOtherNames, other processes share one unnamed group.
func TestGroupOtherNamesCapped(t *testing.T) {
	var infos []*procInfo
	for i := range maxOtherNames + 2 {
		infos = append(infos, &procInfo{pid: i + 1, comm: "p" + strconv.Itoa(i), kind: model.WorkloadOther, files: map[string]bool{}})
	}
	groups := groupProcesses(attributeProcesses(infos, hostIndex(t), nil, time.Time{}))
	named, unnamed := 0, 0
	for _, g := range groups {
		if g.Command != "" {
			named++
		} else {
			unnamed += g.Processes
		}
	}
	if named != maxOtherNames || unnamed != 2 {
		t.Errorf("named %d, unnamed processes %d", named, unnamed)
	}
}

// deniedFS simulates /proc of other users' processes when not running as root.
type deniedFS struct{ fstest.MapFS }

func (d deniedFS) Open(name string) (fs.File, error) {
	if name == "160/maps" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.MapFS.Open(name)
}

func (d deniedFS) ReadLink(name string) (string, error) { return d.MapFS.ReadLink(name) }
func (d deniedFS) Lstat(name string) (fs.FileInfo, error) {
	return d.MapFS.Lstat(name)
}

func TestProcMapsPermissionDeniedFails(t *testing.T) {
	run := &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: hostIndex(t)}}}
	_, err := ProcMapsCollector{Proc: deniedFS{fakeProc()}}.Collect(context.Background(), run)
	if err == nil || !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "1 of 10") {
		t.Fatalf("partial data must fail the collector: %v", err)
	}
}

func TestProcMapsWithoutHostIndex(t *testing.T) {
	run := &Run{}
	res, err := ProcMapsCollector{Proc: fakeProc()}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range as[*ProcMapsResult](t, res).groups {
		if g.PackageIndex != "unavailable" || g.InUse != nil {
			t.Errorf("without index nothing can be resolved: %+v", g)
		}
	}
	if len(run.warnings()) != 1 {
		t.Errorf("warnings: %v", run.warnings())
	}
}

func TestProcMapsHelpers(t *testing.T) {
	tests := []struct {
		line, perms, path string
		ok                bool
	}{
		{"7f1-7f2 r-xp 00028000 08:30 41776                      /usr/lib/libc.so.6", "r-xp", "/usr/lib/libc.so.6", true},
		{"7f1-7f2 rw-p 00000000 00:00 0", "rw-p", "", true},
		{"7f1-7f2 r-xp 0 08:30 1 /opt/a b/c (deleted)", "r-xp", "/opt/a b/c (deleted)", true},
		{"garbage", "", "", false},
	}
	for _, tt := range tests {
		perms, path, ok := parseMapsLine(tt.line)
		if perms != tt.perms || path != tt.path || ok != tt.ok {
			t.Errorf("parseMapsLine(%q) = %q, %q, %v", tt.line, perms, path, ok)
		}
	}
	for path, want := range map[string]string{
		"/system.slice/nginx.service":                               "unit/nginx.service",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/x": "unit/user@1000.service",
		"/system.slice/docker-" + ctID + ".scope":                   "container/" + ctID,
		"/machine.slice/libpod-" + ctID + ".scope/container":        "container/" + ctID,
		"/docker/" + ctID:          "container/" + ctID,
		"/":                        "other/",
		"":                         "other/",
		"/kubepods/burstable/pod1": "other/",
	} {
		k, u, c := attribute(path)
		if got := k + "/" + u + c; got != want {
			t.Errorf("attribute(%q) = %s, want %s", path, got, want)
		}
	}
	if got := cgroupPath([]byte("garbage\n0::/init.scope\n")); got != "/init.scope" {
		t.Errorf("cgroupPath = %q", got)
	}
}

func TestProcMapsTruncatesUnowned(t *testing.T) {
	var lines []string
	for i := range maxUnowned + 5 {
		lines = append(lines, "7f-7f r-xp 0 08:30 1 /opt/lib"+strings.Repeat("x", i)+".so")
	}
	proc := fstest.MapFS{
		"7/exe":    {Data: []byte("/opt/app"), Mode: fs.ModeSymlink},
		"7/cgroup": {Data: []byte("0::/system.slice/app.service\n")},
		"7/maps":   {Data: mapsLines(lines...)},
	}
	run := &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: hostIndex(t)}}}
	res, err := ProcMapsCollector{Proc: proc}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	g := as[*ProcMapsResult](t, res).groups[0]
	if len(g.UnownedFiles) != maxUnowned || !g.UnownedTruncated {
		t.Errorf("unowned: %d truncated=%v", len(g.UnownedFiles), g.UnownedTruncated)
	}
}

// stat is a /proc/<pid>/stat line (proc_pid_stat(5)) with the parent and
// the start time (clock ticks after boot); comm may hold ") ".
func stat(pid int, comm string, ppid int, start uint64) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(fmt.Sprintf(
		"%d (%s) S %d %d %d 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 %d 1000 100 18446744073709551615\n",
		pid, comm, ppid, pid, pid, start))}
}

// TestProcMapsLeavesOutScan: the collector and its ancestors of the scan
// session are no users and need no restart (seen on the demo 2026-12-13:
// "then restart nginx, sshd, sudo"); the SSH listener, an older session
// above them and PID 1 stay.
func TestProcMapsLeavesOutScan(t *testing.T) {
	const boot = 1000                   // ticks: started at boot
	const scan = 9_000_000              // ticks: the scan's connection (25 h after boot)
	const old = scan - 11*60*clockTicks // 11 min before the collector: not the scan's
	link := func(target string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
	}
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	libssl := "7b08d8000000-7b08d8100000 r-xp 00040000 08:30 3001 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
	proc := func(fsys fstest.MapFS, pid int, comm, cgroup string, ppid int, start uint64) {
		dir := strconv.Itoa(pid) + "/"
		fsys[dir+"exe"] = link("/usr/sbin/" + comm)
		fsys[dir+"comm"] = file(comm + "\n")
		fsys[dir+"cgroup"] = file("0::" + cgroup + "\n")
		fsys[dir+"maps"] = &fstest.MapFile{Data: mapsLines(libssl)}
		fsys[dir+"stat"] = stat(pid, comm, ppid, start)
	}
	restarts := func(t *testing.T, fsys fstest.MapFS) []string {
		t.Helper()
		run := &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: hostIndex(t)}}}
		res, err := ProcMapsCollector{Proc: fsys}.Collect(context.Background(), run)
		if err != nil {
			t.Fatal(err)
		}
		var s model.Snapshot
		res.Apply(&s)
		var out []string
		for _, g := range s.Processes {
			for _, r := range g.RestartNeeded {
				out = append(out, fmt.Sprintf("%d %s", r.PID, r.Comm))
			}
		}
		slices.Sort(out)
		return out
	}

	t.Run("systemd host", func(t *testing.T) {
		fsys := fstest.MapFS{"self": link("905")}
		proc(fsys, 1, "systemd", "/init.scope", 0, 1)
		proc(fsys, 600, "sshd", "/system.slice/ssh.service", 1, boot)
		proc(fsys, 700, "tmux: server", "/user.slice/user-1000.slice/session-2.scope", 1, old)
		proc(fsys, 900, "sshd-session", "/user.slice/user-1001.slice/session-9.scope", 600, scan)
		proc(fsys, 901, "sshd-session", "/user.slice/user-1001.slice/session-9.scope", 900, scan+20)
		proc(fsys, 902, "bash", "/user.slice/user-1001.slice/session-9.scope", 901, scan+30)
		proc(fsys, 903, "sudo", "/user.slice/user-1001.slice/session-9.scope", 902, scan+31)
		proc(fsys, 905, "provenum-collect", "/user.slice/user-1001.slice/session-9.scope", 903, scan+40)
		want := []string{"1 systemd", "600 sshd", "700 tmux: server"}
		if got := restarts(t, fsys); !reflect.DeepEqual(got, want) {
			t.Errorf("restarts = %q, want %q", got, want)
		}
	})
	t.Run("sshd is PID 1", func(t *testing.T) {
		// The demo's containers: the session's sshd-session is a child of
		// PID 1, like a daemon on a systemd host.
		fsys := fstest.MapFS{"self": link("40")}
		proc(fsys, 1, "sshd", "/", 0, boot)
		proc(fsys, 7, "nginx", "/", 1, boot+50)
		proc(fsys, 30, "sshd-session", "/", 1, scan)
		proc(fsys, 31, "sshd-session", "/", 30, scan+10)
		proc(fsys, 35, "sudo", "/", 31, scan+12)
		proc(fsys, 40, "provenum-collect", "/", 35, scan+13)
		want := []string{"1 sshd", "7 nginx"}
		if got := restarts(t, fsys); !reflect.DeepEqual(got, want) {
			t.Errorf("restarts = %q, want %q", got, want)
		}
	})
	t.Run("an older session stops the walk", func(t *testing.T) {
		// An admin's shell from an older login runs sudo provenum-collect:
		// only sudo and the collector are the scan's.
		fsys := fstest.MapFS{"self": link("52")}
		proc(fsys, 1, "systemd", "/init.scope", 0, 1)
		proc(fsys, 50, "bash", "/user.slice/user-1000.slice/session-2.scope", 1, old)
		proc(fsys, 51, "sudo", "/user.slice/user-1000.slice/session-2.scope", 50, scan)
		proc(fsys, 52, "provenum-collect", "/user.slice/user-1000.slice/session-2.scope", 51, scan+5)
		want := []string{"1 systemd", "50 bash"}
		if got := restarts(t, fsys); !reflect.DeepEqual(got, want) {
			t.Errorf("restarts = %q, want %q", got, want)
		}
	})
	t.Run("unreadable stat leaves out only the collector", func(t *testing.T) {
		fsys := fstest.MapFS{"self": link("40")}
		proc(fsys, 1, "sshd", "/", 0, boot)
		proc(fsys, 35, "sudo", "/", 1, scan)
		proc(fsys, 40, "provenum-collect", "/", 35, scan+13)
		delete(fsys, "40/stat")
		want := []string{"1 sshd", "35 sudo"}
		if got := restarts(t, fsys); !reflect.DeepEqual(got, want) {
			t.Errorf("restarts = %q, want %q", got, want)
		}
	})
}

func TestReadStat(t *testing.T) {
	fsys := fstest.MapFS{
		"5/stat": stat(5, "a) (b", 4, 123456),
		"6/stat": {Data: []byte("6 (short) S 1 2\n")},
		"7/stat": {Data: []byte("7 no parentheses S 1\n")},
	}
	if st, ok := readStat(fsys, 5); !ok || st.ppid != 4 || st.start != 123456 {
		t.Errorf("readStat(5) = %+v, %v", st, ok)
	}
	for _, pid := range []int{6, 7, 8} {
		if st, ok := readStat(fsys, pid); ok {
			t.Errorf("readStat(%d) = %+v, want not ok", pid, st)
		}
	}
}
