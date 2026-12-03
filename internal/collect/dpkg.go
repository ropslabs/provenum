package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/ropslabs/provenum/internal/collect/deb822"
	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// dpkg status database. Format: deb822 paragraphs as described in
// deb-status(5) and deb-control(5) (manpages.debian.org, trixie):
//   - Status: "<want> <eflag> <status>", e.g. "install ok installed"
//   - Source: "<source-name> [(<source-version>)]"; absent means the source
//     name equals the binary name, and a missing version means it equals the
//     binary version.
//
// The package set matches `dpkg-query -W`: every paragraph except those whose
// status is not-installed (dpkg-query(1), --list/--show without patterns).
const (
	dpkgStatusPath  = "/var/lib/dpkg/status"
	dpkgStatusDPath = "/var/lib/dpkg/status.d" // distroless images: one paragraph per file
	dpkgDir         = "/var/lib/dpkg"
)

var dpkgFields = []string{"Package", "Status", "Architecture", "Version", "Source"}

// ReadDpkg reads the dpkg database from a filesystem root. It returns
// ErrNoDpkg (wrapped) when the root has no dpkg database at all.
func ReadDpkg(fsys fs.FS, warnf func(string, ...any)) ([]model.Package, error) {
	return readDpkg(fsys, hostLimits, nil, warnf)
}

// readDpkg reads the dpkg database within lim, charging what it reads to acct.
func readDpkg(fsys fs.FS, lim dpkgLimits, acct *account, warnf func(string, ...any)) ([]model.Package, error) {
	f, err := rootfs.OpenFile(fsys, dpkgStatusPath)
	if err == nil {
		defer func() { _ = f.Close() }()
		br := newBoundedReader(f, dpkgStatusPath, lim.status)
		br.acct = acct
		return ParseDpkgStatus(br, false, warnf)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if pkgs, derr := readStatusD(fsys, lim, acct, warnf); derr == nil {
		return pkgs, nil
	} else if !errors.Is(derr, fs.ErrNotExist) {
		return nil, derr
	}
	if rootfs.Exists(fsys, dpkgDir) {
		return nil, fmt.Errorf("dpkg directory exists but %s is missing: %w", dpkgStatusPath, err)
	}
	return nil, fmt.Errorf("%w: %s not found", ErrNoDpkg, dpkgDir)
}

// ErrNoDpkg means the filesystem has no dpkg database.
var ErrNoDpkg = errors.New("no dpkg database")

// readStatusD parses distroless-style /var/lib/dpkg/status.d/*, where each
// file holds one package paragraph without a Status field.
func readStatusD(fsys fs.FS, lim dpkgLimits, acct *account, warnf func(string, ...any)) ([]model.Package, error) {
	dir, err := rootfs.Resolve(fsys, dpkgStatusDPath)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dpkgStatusDPath, err)
	}
	var all []model.Package
	left := lim.status // shared by all files in status.d
	for _, e := range entries {
		if e.IsDir() || strings.Contains(e.Name(), ".") { // skip *.md5sums etc.
			continue
		}
		f, err := fsys.Open(path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("open %s/%s: %w", dpkgStatusDPath, e.Name(), err)
		}
		br := newBoundedReader(f, dpkgStatusDPath, left)
		br.limit = lim.status // report the total limit, not what was left
		br.acct = acct
		pkgs, err := ParseDpkgStatus(br, true, warnf)
		left = br.left
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", dpkgStatusDPath, e.Name(), err)
		}
		all = append(all, pkgs...)
	}
	sortPackages(all)
	return all, nil
}

// ParseDpkgStatus parses a dpkg status file. If implicitInstalled is true,
// paragraphs without a Status field count as installed (distroless status.d).
func ParseDpkgStatus(r io.Reader, implicitInstalled bool, warnf func(string, ...any)) ([]model.Package, error) {
	if warnf == nil {
		warnf = func(string, ...any) {}
	}
	pkgs := []model.Package{}
	n := 0
	err := deb822.Parse(r, dpkgFields, func(p deb822.Paragraph) error {
		n++
		name := p.Get("Package")
		if name == "" {
			warnf("dpkg status paragraph %d has no Package field; skipped", n)
			return nil
		}
		want, state := "install", "installed"
		if st := p.Get("Status"); st != "" {
			f := strings.Fields(st)
			if len(f) != 3 {
				warnf("package %s: malformed Status field; skipped", clip(name))
				return nil
			}
			want, state = f[0], f[2]
		} else if !implicitInstalled {
			warnf("package %s: no Status field; skipped", clip(name))
			return nil
		}
		if state == "not-installed" {
			return nil
		}
		version := p.Get("Version")
		srcName, srcVersion := parseSource(p.Get("Source"), name, version)
		pkgs = append(pkgs, model.Package{
			Name:          name,
			Arch:          p.Get("Architecture"),
			Version:       version,
			SourceName:    srcName,
			SourceVersion: srcVersion,
			Status:        state,
			Want:          want,
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse dpkg status: %w", err)
	}
	sortPackages(pkgs)
	return pkgs, nil
}

// parseSource splits "name (version)"; defaults follow deb-control(5).
func parseSource(field, binName, binVersion string) (name, version string) {
	field = strings.TrimSpace(field)
	if field == "" {
		return binName, binVersion
	}
	name, rest, hasVersion := strings.Cut(field, " ")
	rest = strings.TrimSpace(rest)
	if hasVersion && strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
		return name, strings.TrimSpace(rest[1 : len(rest)-1])
	}
	return name, binVersion
}

func sortPackages(p []model.Package) {
	sort.Slice(p, func(i, j int) bool {
		if p[i].Name != p[j].Name {
			return p[i].Name < p[j].Name
		}
		return p[i].Arch < p[j].Arch
	})
}

// DpkgCollector reads the host's dpkg database.
type DpkgCollector struct{ Root fs.FS }

// Name implements Collector.
func (DpkgCollector) Name() string { return "dpkg" }

// Deps implements Collector.
func (DpkgCollector) Deps() []string { return nil }

// Collect implements Collector.
func (c DpkgCollector) Collect(_ context.Context, run *Run) (Result, error) {
	pkgs, err := ReadDpkg(c.Root, run.Warnf)
	if errors.Is(err, ErrNoDpkg) {
		return nil, Unsupported("not a dpkg-based system: %v", err)
	}
	if err != nil {
		return nil, err
	}
	return &DpkgResult{Packages: pkgs}, nil
}

// DpkgResult holds the parsed dpkg database.
type DpkgResult struct{ Packages []model.Package }

// Apply implements Result.
func (r *DpkgResult) Apply(s *model.Snapshot) { s.Packages = r.Packages }
