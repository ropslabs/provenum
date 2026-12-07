package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/ropslabs/provenum/internal/model"
)

// setuid reports the package files with the setuid or setgid bit (sudo,
// pkexec, passwd, …). Their flaws are exploited by starting them, so they
// matter whether or not they run at scan time (procmaps sees only what
// runs). Only files registered by dpkg are checked, with lstat(2): a
// symlink is never followed and never counts.
const maxSetuidFiles = 1000

// setuidSkip are trees that hold data, configuration and kernel modules,
// not programs; skipping them keeps the check to a few thousand lstat calls
// (about 6,000 on a typical Debian host instead of 45,000).
var setuidSkip = []string{
	"/usr/share/", "/usr/include/", "/usr/src/", "/etc/", "/var/", "/boot/",
	"/usr/lib/modules/", "/usr/lib/firmware/",
}

// SetuidCollector reports setuid and setgid package files of the host.
type SetuidCollector struct{ Root fs.FS }

// Name implements Collector.
func (SetuidCollector) Name() string { return "setuid" }

// Deps implements Collector.
func (SetuidCollector) Deps() []string { return []string{"dpkgfiles"} }

// Collect implements Collector.
func (c SetuidCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	f, ok := DepResult[*DpkgFilesResult](run, "dpkgfiles")
	if !ok {
		// Unknown is not absent: without the index nothing is known.
		return nil, errors.New("package file index unavailable (collector dpkgfiles did not succeed)")
	}
	var out []model.SetuidFile
	var failed []string
	checked := 0
	for p, owner := range f.Index.All() {
		if skipSetuid(p) {
			continue
		}
		if checked++; checked%1024 == 0 && ctx.Err() != nil {
			return nil, fmt.Errorf("check package files: %w", ctx.Err())
		}
		fi, err := fs.Lstat(c.Root, strings.TrimPrefix(p, "/"))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // removed by the admin, or a diverted file: nothing to start
		case err != nil:
			failed = append(failed, p)
			continue
		}
		m := fi.Mode()
		if !m.IsRegular() || m&(fs.ModeSetuid|fs.ModeSetgid) == 0 {
			continue
		}
		if len(out) == maxSetuidFiles {
			return nil, fmt.Errorf("more than %d setuid or setgid package files", maxSetuidFiles)
		}
		out = append(out, model.SetuidFile{Path: p, Package: owner, Mode: octalMode(m)})
	}
	if len(failed) > 0 {
		// A file that cannot be checked may be setuid: the list would be
		// incomplete, and an incomplete list reads as "not setuid".
		sort.Strings(failed)
		return nil, fmt.Errorf("could not check %d package files, e.g. %s", len(failed), failed[0])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return setuidResult(out), nil
}

func skipSetuid(p string) bool {
	for _, s := range setuidSkip {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// octalMode formats permission and special bits the way chmod(1) takes
// them, e.g. "4755" or "2755".
func octalMode(m fs.FileMode) string {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return fmt.Sprintf("%04o", v)
}

type setuidResult []model.SetuidFile

// Apply implements Result.
func (r setuidResult) Apply(s *model.Snapshot) {
	s.SetuidFiles = []model.SetuidFile(r)
	if s.SetuidFiles == nil {
		s.SetuidFiles = []model.SetuidFile{} // succeeded, found none
	}
}
