package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// procmaps decides what is "in use": every executable mapping of every
// process (the executable itself and all shared libraries), read from
// /proc/<pid>/maps and /proc/<pid>/exe.
//
// /proc/<pid>/maps (proc_pid_maps(5)): "address perms offset dev inode
// pathname"; file-backed mappings whose file was deleted (e.g. replaced by
// a package upgrade) carry the suffix " (deleted)".
// /proc/<pid>/cgroup (proc_pid_cgroup(5)): "hierarchy-ID:controllers:path";
// cgroup v2 uses "0::<path>", v1 hosts name the systemd hierarchy
// "name=systemd". The path attributes a process to a systemd unit
// (/system.slice/nginx.service) or a container (docker-<id>.scope,
// libpod-<id>.scope, /docker/<id>).
//
// Restart needed: a process maps a deleted file whose path is owned by a
// package today. This excludes memfd, /dev/shm, JIT and other temporary
// mappings that are not package files.
//
// The scan's own processes are left out: the collector (/proc/self) and
// its ancestors that started at most scanWindow before it, up to the first
// that is older, never PID 1. Over SSH these are sudo, the shell and the
// session's sshd-session (or per-connection sshd), started when the scan
// connected; they end with the scan, and naming them as users or restarts
// would be a false alarm on every host. The SSH listener, cron or an agent
// that started the collector run longer and stay. The parent is not the
// criterion: where sshd is PID 1 (a container), the session's sshd-session
// is a child of PID 1 like a daemon on a systemd host. A daemon started
// within scanWindow before the scan misses its own use in that scan.
// /proc/<pid>/stat (proc_pid_stat(5)): "pid (comm) state ppid … starttime
// …" (starttime is field 22, in clock ticks since boot); comm may hold
// spaces and parentheses, so the fields are read after the last ')'.
const (
	procmapsWorkers = 8
	maxUnowned      = 50
	maxMapsSize     = 64 << 20
	// maxOtherNames caps the groups of other processes named after their
	// process; further names fall into one unnamed group.
	maxOtherNames = 32
	maxCommLen    = 64
)

// ProcMapsCollector reports files in use and processes needing a restart.
type ProcMapsCollector struct {
	Proc fs.FS
}

// Name implements Collector.
func (ProcMapsCollector) Name() string { return "procmaps" }

// Deps implements Collector.
func (ProcMapsCollector) Deps() []string {
	return append([]string{"dpkgfiles", "containerpkgs"}, containerRuntimes...)
}

type procInfo struct {
	pid      int
	comm     string
	kind     string
	unit     string
	ctID     string
	files    map[string]bool // path -> deleted
	denied   bool
	vanished bool
}

// Collect implements Collector.
func (c ProcMapsCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	entries, err := fs.ReadDir(c.Proc, ".")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	scan := scanProcesses(c.Proc)
	var pids []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 && !scan[pid] {
			pids = append(pids, pid)
		}
	}

	infos := make([]*procInfo, len(pids))
	var wg sync.WaitGroup
	sem := make(chan struct{}, procmapsWorkers)
	for i, pid := range pids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() == nil {
				infos[i] = c.readProcess(pid)
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan processes: %w", err)
	}

	denied, scanned := 0, 0
	for _, p := range infos {
		if p == nil || p.vanished {
			continue
		}
		scanned++
		if p.denied {
			denied++
		}
	}
	if denied > 0 {
		return nil, fmt.Errorf("could not read %d of %d processes (permission denied); in-use data would be incomplete, run as root", denied, scanned)
	}

	hostIx := (*FileIndex)(nil)
	if f, ok := DepResult[*DpkgFilesResult](run, "dpkgfiles"); ok {
		hostIx = f.Index
	} else {
		run.Warnf("host file index unavailable: host processes cannot be mapped to packages")
	}
	var ctIx map[string]*FileIndex
	if r, ok := DepResult[*ContainerPkgsResult](run, "containerpkgs"); ok {
		ctIx = r.Indexes
	}
	return procmapsResult(groupProcesses(infos, hostIx, ctIx)), nil
}

func (c ProcMapsCollector) readProcess(pid int) *procInfo {
	p := &procInfo{pid: pid, files: map[string]bool{}}
	dir := strconv.Itoa(pid)
	classify := func(err error) bool { // returns true if the process should be skipped
		switch {
		case err == nil:
			return false
		case errors.Is(err, fs.ErrPermission):
			p.denied = true
		default:
			p.vanished = true // exited meanwhile (ENOENT/ESRCH) or kernel thread
		}
		return true
	}

	// Kernel threads have no executable: readlink(exe) fails with ENOENT.
	exe, err := readLink(c.Proc, dir+"/exe")
	if classify(err) {
		return p
	}
	maps, err := rootfs.ReadFile(c.Proc, dir+"/maps", maxMapsSize)
	if classify(err) {
		return p
	}
	cg, err := rootfs.ReadFile(c.Proc, dir+"/cgroup", 1<<20)
	if classify(err) {
		return p
	}
	if comm, err := rootfs.ReadFile(c.Proc, dir+"/comm", 4096); err == nil {
		p.comm = commName(comm)
	}
	p.kind, p.unit, p.ctID = attribute(cgroupPath(cg))

	if path, deleted, ok := mappedPath(exe); ok {
		p.files[path] = p.files[path] || deleted
	}
	sc := bufio.NewScanner(bytes.NewReader(maps))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		perms, rest, ok := parseMapsLine(sc.Text())
		if !ok || len(perms) < 3 || perms[2] != 'x' {
			continue
		}
		if path, deleted, ok := mappedPath(rest); ok {
			p.files[path] = p.files[path] || deleted
		}
	}
	return p
}

// maxScanAncestors caps the walk up from the collector (a cycle in a
// broken /proc must not loop).
const maxScanAncestors = 32

// scanWindow: ancestors started at most this long before the collector
// belong to the scan (connecting and copying the collector included).
// clockTicks is USER_HZ, the unit of starttime: 100 on every architecture
// Provenum builds for (amd64, arm64); sysconf(_SC_CLK_TCK) would need cgo.
const (
	scanWindow = 10 * time.Minute
	clockTicks = 100
)

// scanProcesses are the PIDs of the scan's own processes (see the top of
// this file); empty when /proc/self cannot be read. A process that cannot
// be read ends the walk: the scan then leaves out less, never more.
func scanProcesses(proc fs.FS) map[int]bool {
	self, err := readLink(proc, "self")
	if err != nil {
		return nil
	}
	pid, err := strconv.Atoi(self)
	if err != nil || pid <= 0 {
		return nil
	}
	scan := map[int]bool{pid: true}
	st, ok := readStat(proc, pid)
	if !ok {
		return scan
	}
	since := st.start - uint64(scanWindow/time.Second)*clockTicks
	for range maxScanAncestors {
		if st.ppid <= 1 || scan[st.ppid] {
			break
		}
		parent, ok := readStat(proc, st.ppid)
		if !ok || parent.start < since {
			break
		}
		scan[st.ppid] = true
		st = parent
	}
	return scan
}

type procStat struct {
	ppid  int
	start uint64 // clock ticks after boot
}

// readStat reads a process's parent and start time from /proc/<pid>/stat.
func readStat(proc fs.FS, pid int) (procStat, bool) {
	b, err := rootfs.ReadFile(proc, strconv.Itoa(pid)+"/stat", 4096)
	if err != nil {
		return procStat{}, false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return procStat{}, false
	}
	f := strings.Fields(s[i+1:]) // f[0] is field 3 (state)
	if len(f) < 20 {
		return procStat{}, false
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil || ppid < 0 {
		return procStat{}, false
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return procStat{}, false
	}
	return procStat{ppid: ppid, start: start}, true
}

func readLink(fsys fs.FS, name string) (string, error) {
	rl, ok := fsys.(fs.ReadLinkFS)
	if !ok {
		return "", fmt.Errorf("readlink %s: %w", name, errors.ErrUnsupported)
	}
	target, err := rl.ReadLink(name)
	if err != nil {
		return "", fmt.Errorf("readlink %s: %w", name, err)
	}
	return target, nil
}

// parseMapsLine returns the perms field and the pathname of a maps line.
// The pathname is everything after the 5th field and may contain spaces.
func parseMapsLine(line string) (perms, path string, ok bool) {
	rest := line
	var fields [5]string
	for i := range fields {
		rest = strings.TrimLeft(rest, " ")
		j := strings.IndexByte(rest, ' ')
		if j < 0 {
			if i < 4 {
				return "", "", false
			}
			fields[i], rest = rest, ""
			break
		}
		fields[i], rest = rest[:j], rest[j:]
	}
	return fields[1], strings.TrimLeft(rest, " "), true
}

// mappedPath strips the " (deleted)" marker and filters pseudo paths.
func mappedPath(p string) (path string, deleted bool, ok bool) {
	if !strings.HasPrefix(p, "/") {
		return "", false, false // anonymous, [vdso], [heap], ...
	}
	path, deleted = strings.CutSuffix(p, " (deleted)")
	return path, deleted, true
}

func cgroupPath(b []byte) string {
	var v1 string
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			return parts[2] // cgroup v2 (unified)
		}
		if strings.Contains(parts[1], "name=systemd") {
			v1 = parts[2]
		}
	}
	return v1
}

var containerCgroupRE = regexp.MustCompile(`(?:docker|libpod)[-/]([0-9a-f]{64})(?:\.scope)?(?:/|$)`)

// attribute maps a cgroup path to a workload.
func attribute(path string) (kind, unit, containerID string) {
	if m := containerCgroupRE.FindStringSubmatch(path); m != nil {
		return model.WorkloadContainer, "", m[1]
	}
	for _, c := range strings.Split(path, "/") {
		if c == "" || strings.HasSuffix(c, ".slice") {
			continue
		}
		for _, suffix := range []string{".service", ".scope", ".socket", ".mount", ".swap"} {
			if strings.HasSuffix(c, suffix) {
				return model.WorkloadUnit, c, ""
			}
		}
		break
	}
	return model.WorkloadOther, "", ""
}

// commName is the process name from /proc/<pid>/comm. Any process can set
// its own name, so control characters and invalid UTF-8 become "?", and the
// name is capped (the kernel keeps 15 bytes, TASK_COMM_LEN).
func commName(b []byte) string {
	s := strings.TrimSpace(strings.ToValidUTF8(string(b), "?"))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
	if len(s) > maxCommLen {
		s = strings.ToValidUTF8(s[:maxCommLen], "")
	}
	return s
}

type groupAcc struct {
	g       model.ProcessGroup
	inUse   map[string]map[string]bool
	unowned map[string]bool
}

func groupProcesses(infos []*procInfo, hostIx *FileIndex, ctIx map[string]*FileIndex) []model.ProcessGroup {
	groups := map[string]*groupAcc{}
	names := map[string]bool{} // process names of other processes with a group
	for _, p := range infos {
		if p == nil || p.vanished || p.denied {
			continue
		}
		// Other processes are grouped by process name, so that a package's
		// use names the program (nginx) on hosts without systemd units.
		command := ""
		if p.kind == model.WorkloadOther && p.comm != "" && (names[p.comm] || len(names) < maxOtherNames) {
			command, names[p.comm] = p.comm, true
		}
		key := p.kind + "\x00" + p.unit + p.ctID + "\x00" + command
		acc := groups[key]
		ix := hostIx
		if p.kind == model.WorkloadContainer {
			ix = ctIx[p.ctID]
		}
		if acc == nil {
			acc = &groupAcc{
				g:       model.ProcessGroup{Kind: p.kind, Unit: p.unit, ContainerID: p.ctID, Command: command, PackageIndex: "ok"},
				inUse:   map[string]map[string]bool{},
				unowned: map[string]bool{},
			}
			if ix == nil {
				acc.g.PackageIndex = "unavailable"
			}
			groups[key] = acc
		}
		acc.g.Processes++
		if ix == nil {
			continue
		}
		var deleted []model.DeletedFile
		for _, path := range sortedKeys(p.files) {
			owner, owned := ix.Owner(path)
			switch {
			case p.files[path] && owned:
				deleted = append(deleted, model.DeletedFile{Path: path, Package: owner})
			case p.files[path]:
				// deleted but not a package file (memfd, JIT, /dev/shm, tmp): ignore
			case owned:
				if acc.inUse[owner] == nil {
					acc.inUse[owner] = map[string]bool{}
				}
				acc.inUse[owner][path] = true
			default:
				acc.unowned[path] = true
			}
		}
		if len(deleted) > 0 {
			acc.g.RestartNeeded = append(acc.g.RestartNeeded, model.RestartNeeded{PID: p.pid, Comm: p.comm, DeletedFiles: deleted})
		}
	}

	out := make([]model.ProcessGroup, 0, len(groups))
	for _, key := range sortedKeys(groups) {
		acc := groups[key]
		for _, pkg := range sortedKeys(acc.inUse) {
			acc.g.InUse = append(acc.g.InUse, model.InUsePackage{Package: pkg, Files: sortedKeys(acc.inUse[pkg])})
		}
		unowned := sortedKeys(acc.unowned)
		if len(unowned) > maxUnowned {
			unowned, acc.g.UnownedTruncated = unowned[:maxUnowned], true
		}
		if len(unowned) > 0 {
			acc.g.UnownedFiles = unowned
		}
		sort.Slice(acc.g.RestartNeeded, func(i, j int) bool { return acc.g.RestartNeeded[i].PID < acc.g.RestartNeeded[j].PID })
		out = append(out, acc.g)
	}
	kindOrder := map[string]int{model.WorkloadUnit: 0, model.WorkloadContainer: 1, model.WorkloadOther: 2}
	sort.SliceStable(out, func(i, j int) bool { return kindOrder[out[i].Kind] < kindOrder[out[j].Kind] })
	return out
}

type procmapsResult []model.ProcessGroup

func (r procmapsResult) Apply(s *model.Snapshot) { s.Processes = []model.ProcessGroup(r) }
