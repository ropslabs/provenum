package collect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"path"
	"strings"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// dpkg records the files of each package in /var/lib/dpkg/info/<pkg>.list,
// one absolute path per line; <pkg> is arch-qualified ("libc6:amd64") for
// Multi-Arch: same packages.
const dpkgInfoPath = "/var/lib/dpkg/info"

// mergedUsrDirs are top-level directories that are symlinks into /usr on
// merged-/usr systems. dpkg may register a file under either spelling
// (Debian 12 registers /sbin/agetty, Ubuntu 24.04 /usr/sbin/agetty), while
// the kernel reports the canonical /usr path for running processes.
var mergedUsrDirs = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

// FileIndex maps file paths to the package that owns them.
type FileIndex struct {
	owners    map[string]int // canonical path -> index into refs
	refs      []string
	installed []bool
	aliases   []string   // "/bin/" etc. that are symlinks into /usr
	read      int64      // bytes of .list files read so far
	lim       dpkgLimits // listFile and listTotal bound the .list files
	acct      *account   // charged for every byte read; nil for the host
}

// Owner returns the "name:arch" of the package owning path p.
func (ix *FileIndex) Owner(p string) (string, bool) {
	if ix == nil {
		return "", false
	}
	i, ok := ix.owners[ix.canonical(p)]
	if !ok {
		return "", false
	}
	return ix.refs[i], true
}

// Len returns the number of indexed paths.
func (ix *FileIndex) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.owners)
}

// PathsWithPrefix returns all indexed (canonical) paths starting with prefix,
// sorted, mapped to their owner.
func (ix *FileIndex) PathsWithPrefix(prefix string) map[string]string {
	out := map[string]string{}
	if ix == nil {
		return out
	}
	prefix = ix.canonical(prefix)
	for p, i := range ix.owners {
		if strings.HasPrefix(p, prefix) {
			out[p] = ix.refs[i]
		}
	}
	return out
}

// All yields every indexed (canonical) path with its owner, in no order.
func (ix *FileIndex) All() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		if ix == nil {
			return
		}
		for p, i := range ix.owners {
			if !yield(p, ix.refs[i]) {
				return
			}
		}
	}
}

func (ix *FileIndex) canonical(p string) string {
	p = path.Clean(p)
	for _, a := range ix.aliases {
		if strings.HasPrefix(p, a) {
			return "/usr" + p
		}
	}
	return p
}

// BuildFileIndex reads all .list files under fsys. pkgs (may be nil) is used
// to arch-qualify packages whose .list file name carries no architecture.
func BuildFileIndex(fsys fs.FS, pkgs []model.Package, warnf func(string, ...any)) (*FileIndex, error) {
	return buildFileIndex(fsys, pkgs, hostLimits, nil, warnf)
}

// buildFileIndex reads all .list files within lim, charging them to acct.
func buildFileIndex(fsys fs.FS, pkgs []model.Package, lim dpkgLimits, acct *account, warnf func(string, ...any)) (*FileIndex, error) {
	if warnf == nil {
		warnf = func(string, ...any) {}
	}
	dir, err := rootfs.Resolve(fsys, dpkgInfoPath)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dpkgInfoPath, err)
	}
	ix := &FileIndex{owners: map[string]int{}, aliases: detectMergedUsr(fsys), lim: lim, acct: acct}
	return ix.build(fsys, dir, entries, pkgs, warnf)
}

func (ix *FileIndex) build(fsys fs.FS, dir string, entries []fs.DirEntry, pkgs []model.Package, warnf func(string, ...any)) (*FileIndex, error) {
	byName := map[string][]model.Package{}
	for _, p := range pkgs {
		byName[p.Name] = append(byName[p.Name], p)
	}
	unqualified := 0
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".list")
		if !ok || e.IsDir() {
			continue
		}
		ref, installed := resolveListRef(name, byName, pkgs != nil)
		if !strings.Contains(ref, ":") {
			unqualified++
		}
		if err := ix.addList(fsys, path.Join(dir, e.Name()), ref, installed); err != nil {
			return nil, err
		}
	}
	if pkgs == nil {
		warnf("dpkg database unavailable: package references are not architecture-qualified")
	} else if unqualified > 0 {
		warnf("%d .list files belong to no package in the dpkg database", unqualified)
	}
	return ix, nil
}

func resolveListRef(name string, byName map[string][]model.Package, havePkgs bool) (ref string, installed bool) {
	if n, arch, ok := strings.Cut(name, ":"); ok {
		for _, p := range byName[n] {
			if p.Arch == arch {
				return p.Ref(), p.Status == "installed"
			}
		}
		return name, !havePkgs
	}
	if c := byName[name]; len(c) == 1 {
		return c[0].Ref(), c[0].Status == "installed"
	}
	return name, !havePkgs
}

func (ix *FileIndex) addList(fsys fs.FS, name, ref string, installed bool) error {
	f, err := fsys.Open(name)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	idx := len(ix.refs)
	ix.refs = append(ix.refs, ref)
	ix.installed = append(ix.installed, installed)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var size int64
	for sc.Scan() {
		line := sc.Text()
		n := int64(len(line)) + 1
		size += n
		ix.read += n
		if size > ix.lim.listFile {
			return fmt.Errorf("%s: larger than %d bytes", name, ix.lim.listFile)
		}
		if ix.read > ix.lim.listTotal {
			return fmt.Errorf("%s: .list files larger than %d bytes in total", dpkgInfoPath, ix.lim.listTotal)
		}
		if err := ix.acct.take(n); err != nil {
			return err
		}
		if !strings.HasPrefix(line, "/") || line == "/." {
			continue
		}
		key := ix.canonical(line)
		if prev, ok := ix.owners[key]; ok && (ix.installed[prev] || !installed) {
			continue // first installed owner wins; config-files packages never override
		}
		ix.owners[key] = idx
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	return nil
}

func detectMergedUsr(fsys fs.FS) []string {
	rl, ok := fsys.(fs.ReadLinkFS)
	if !ok {
		return nil
	}
	var aliases []string
	for _, d := range mergedUsrDirs {
		target, err := rl.ReadLink(d)
		if err != nil {
			continue
		}
		if path.Clean(strings.TrimPrefix(target, "/")) == "usr/"+d {
			aliases = append(aliases, "/"+d+"/")
		}
	}
	return aliases
}

// DpkgFilesCollector builds the path → package index of the host. It adds
// nothing to the snapshot itself; systemd, kernel and procmaps use it.
type DpkgFilesCollector struct{ Root fs.FS }

// Name implements Collector.
func (DpkgFilesCollector) Name() string { return "dpkgfiles" }

// Deps implements Collector.
func (DpkgFilesCollector) Deps() []string { return []string{"dpkg"} }

// Collect implements Collector.
func (c DpkgFilesCollector) Collect(_ context.Context, run *Run) (Result, error) {
	var pkgs []model.Package
	if d, ok := DepResult[*DpkgResult](run, "dpkg"); ok {
		pkgs = d.Packages
	}
	ix, err := BuildFileIndex(c.Root, pkgs, run.Warnf)
	if errors.Is(err, fs.ErrNotExist) && !rootfs.Exists(c.Root, dpkgDir) {
		return nil, Unsupported("not a dpkg-based system: %s not found", dpkgDir)
	}
	if err != nil {
		return nil, err
	}
	return &DpkgFilesResult{Index: ix}, nil
}

// DpkgFilesResult carries the file index to dependent collectors.
type DpkgFilesResult struct{ Index *FileIndex }

// Apply implements Result; the index is internal and not part of the snapshot.
func (*DpkgFilesResult) Apply(*model.Snapshot) {}
