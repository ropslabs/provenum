package collect

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// dpkglog reads the upgrade history of the packages whose replaced files a
// running host process maps, for the restart gap (ADR 0010): a process that
// started before the upgrade that replaced its files runs the version that
// upgrade replaced.
//
// Format (dpkg(1), option --log; checked against dpkg 1.21.22, Debian 12,
// and a real log, testdata/dpkglog): "YYYY-MM-DD HH:MM:SS action pkg
// installed-version available-version" for the actions install, upgrade,
// configure, trigproc, disappear, remove and purge, "YYYY-MM-DD HH:MM:SS
// status state pkg installed-version" for status changes, plus startup and
// conffile lines. dpkg writes pkg as name:arch (also ":all") and the time
// in the local time zone (strftime of localtime(3) in dpkg's log.c), which
// glibc takes from /etc/localtime, UTC without it. The time is converted
// with the root's /etc/localtime; in the hour that repeats when summer time
// ends, the earlier of the two times is taken.
//
// Files are replaced between an upgrade's "upgrade" line and its "status
// unpacked <pkg> <new version>" line (the unpack phase), so the time of
// the latter is when the new files were in place.
//
// Logrotate keeps old logs as dpkg.log.1 and dpkg.log.N.gz (Debian's
// /etc/logrotate.d/dpkg: monthly, 12 kept, delaycompress). They are read
// newest first, up to the first that is missing or cannot be read: Since
// is the oldest entry of the logs read, from which the history is
// complete.
const (
	dpkgLogDir = "var/log"
	dpkgLog    = "dpkg.log"
	// maxDpkgLogFiles caps the rotated logs read; maxDpkgLogSize the bytes
	// read from each (decompressed).
	maxDpkgLogFiles = 60
	maxDpkgLogSize  = 64 << 20
	// maxUpgrades caps the upgrades reported; beyond it the oldest are
	// left out and Since moves to the oldest kept.
	maxUpgrades = 5000
	dpkgLogTime = "2006-01-02 15:04:05"
)

// DpkgLogCollector reads /var/log/dpkg.log and its rotated copies.
type DpkgLogCollector struct {
	Root fs.FS
}

// Name implements Collector.
func (DpkgLogCollector) Name() string { return "dpkglog" }

// Deps implements Collector: the packages to look up are those of
// procmaps' attribution (one attribution, ADR 0017).
func (DpkgLogCollector) Deps() []string { return []string{"procmaps"} }

type dpkgLogResult model.PackageLog

func (r *dpkgLogResult) Apply(s *model.Snapshot) {
	l := model.PackageLog(*r)
	s.PackageLog = &l
}

// Collect implements Collector.
func (c DpkgLogCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	pm, ok := DepResult[*ProcMapsResult](run, "procmaps")
	if !ok {
		return nil, Skipped("procmaps did not succeed: no processes to look up")
	}
	wanted := map[string]bool{}
	for _, p := range pm.Processes {
		if p.Kind == model.WorkloadContainer {
			continue // maps the container's files, not the host's packages
		}
		for _, pkg := range p.Replaced() {
			wanted[pkg] = true
		}
	}
	res := &dpkgLogResult{Upgrades: []model.PackageUpgrade{}}
	if len(wanted) == 0 {
		return res, nil // nothing to look up: the logs are not read
	}
	loc, err := localZone(c.Root)
	if err != nil {
		return nil, err
	}
	files, err := dpkgLogFiles(c.Root)
	if err != nil {
		return nil, err
	}
	var parts [][]model.PackageUpgrade // newest log first
	for _, name := range files {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("read dpkg logs: %w", err)
		}
		ups, since, err := readDpkgLog(c.Root, name, loc, wanted)
		if err != nil {
			run.Warnf("%s: %v: older logs not read", "/"+dpkgLogDir+"/"+name, err)
			break
		}
		parts = append(parts, ups)
		if !since.IsZero() {
			res.Since = since
		}
	}
	for _, ups := range slices.Backward(parts) {
		res.Upgrades = append(res.Upgrades, ups...)
	}
	if n := len(res.Upgrades); n > maxUpgrades {
		res.Upgrades = slices.Clone(res.Upgrades[n-maxUpgrades:])
		res.Since = res.Upgrades[0].Time
		run.Warnf("%d upgrades of packages still loaded: only the newest %d reported", n, maxUpgrades)
	}
	return res, nil
}

// localZone is the root's local time zone: /etc/localtime, UTC without it.
func localZone(root fs.FS) (*time.Location, error) {
	b, err := rootfs.ReadFile(root, "/etc/localtime", 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return time.UTC, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read /etc/localtime: %w", err)
	}
	loc, err := time.LoadLocationFromTZData("localtime", b)
	if err != nil {
		return nil, fmt.Errorf("parse /etc/localtime: %w", err)
	}
	return loc, nil
}

// dpkgLogFiles returns dpkg.log, dpkg.log.1, dpkg.log.2(.gz), … newest
// first, up to the first number missing; none when there is no dpkg.log.
func dpkgLogFiles(root fs.FS) ([]string, error) {
	dir, err := rootfs.Resolve(root, "/"+dpkgLogDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("resolve /%s: %w", dpkgLogDir, err)
	}
	entries, err := fs.ReadDir(root, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read /%s: %w", dpkgLogDir, err)
	}
	byNum := map[int]string{}
	for _, e := range entries {
		name := e.Name()
		if name == dpkgLog {
			byNum[0] = name
			continue
		}
		rest, ok := strings.CutPrefix(name, dpkgLog+".")
		if !ok {
			continue
		}
		rest = strings.TrimSuffix(rest, ".gz")
		if n, err := strconv.Atoi(rest); err == nil && n > 0 && n <= maxDpkgLogFiles {
			if old, dup := byNum[n]; !dup || strings.HasSuffix(old, ".gz") {
				byNum[n] = name // dpkg.log.2 before dpkg.log.2.gz
			}
		}
	}
	var out []string
	for n := 0; n <= maxDpkgLogFiles; n++ {
		name, ok := byNum[n]
		if !ok {
			break
		}
		out = append(out, name)
	}
	return out, nil
}

// readDpkgLog returns the upgrades of the wanted packages in one log, in
// log order, and the time of its first entry.
func readDpkgLog(root fs.FS, name string, loc *time.Location, wanted map[string]bool) ([]model.PackageUpgrade, time.Time, error) {
	f, err := rootfs.OpenFile(root, "/"+dpkgLogDir+"/"+name)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("gzip: %w", err)
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}
	lr := &io.LimitedReader{R: r, N: maxDpkgLogSize + 1}
	var (
		ups     []model.PackageUpgrade
		first   time.Time
		pending = map[string]int{} // pkg -> index of its upgrade not yet unpacked
	)
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		at, err := time.ParseInLocation(dpkgLogTime, f[0]+" "+f[1], loc)
		if err != nil {
			continue // not an entry (a damaged line)
		}
		at = at.UTC()
		if first.IsZero() {
			first = at
		}
		switch {
		case f[2] == "upgrade" && len(f) == 6 && wanted[f[3]]:
			pending[f[3]] = len(ups)
			ups = append(ups, model.PackageUpgrade{Time: at, Package: f[3], From: f[4], To: f[5]})
		case f[2] == "status" && len(f) == 6 && f[3] == "unpacked":
			if i, ok := pending[f[4]]; ok && ups[i].To == f[5] {
				ups[i].Time = at
				delete(pending, f[4])
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, time.Time{}, fmt.Errorf("read: %w", err)
	}
	if lr.N <= 0 {
		return nil, time.Time{}, fmt.Errorf("larger than %d MiB", maxDpkgLogSize>>20)
	}
	return ups, first, nil
}
