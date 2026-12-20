package collect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/collect/deb822"
	"github.com/ropslabs/provenum/internal/collect/lz4"
	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// apt keeps the downloaded indexes in /var/lib/apt/lists. File names are the
// URI with "/" replaced by "_":
//
//	deb.debian.org_debian_dists_bookworm_InRelease
//	deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages[.gz|.lz4|...]
//
// Packages files are deb822 paragraphs (Package, Version, Architecture, ...).
// (In)Release files carry the archive metadata (Origin, Suite, Codename, Date,
// NotAutomatic, ...); InRelease is the PGP clear-signed variant.
// Reference: Debian wiki "DebianRepository/Format".
//
// This collector only reads files; it never runs apt-get update. It reports
// the versions available in the lists, not apt's candidate: pin priorities
// and NotAutomatic suites are evaluated later on the server.
const aptListsPath = "/var/lib/apt/lists"

// compression suffixes apt may use (Acquire::GzipIndexes / CompressionTypes).
// Uncompressed, gzip and lz4 lists are readable (lz4: Docker's Debian images
// keep their lists with Acquire::GzipIndexes); the others are reported.
var listCompressions = []string{".gz", ".lz4", ".xz", ".zst", ".bz2", ".lzma"}

// ReadAptLists reads apt's lists and returns list metadata and, for every
// package in installed, the versions present in the lists.
func ReadAptLists(ctx context.Context, fsys fs.FS, installed []model.Package, warnf func(string, ...any)) ([]model.AptList, []model.AvailablePackage, error) {
	if warnf == nil {
		warnf = func(string, ...any) {}
	}
	dir, err := rootfs.Resolve(fsys, aptListsPath)
	if err != nil {
		return nil, nil, err
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", aptListsPath, err)
	}

	releases := map[string]string{} // prefix -> release file name
	type listFile struct{ name, id, compression string }
	var lists []listFile
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() {
			continue
		}
		switch {
		case strings.HasSuffix(n, "_InRelease"):
			releases[strings.TrimSuffix(n, "_InRelease")] = n
		case strings.HasSuffix(n, "_Release"):
			p := strings.TrimSuffix(n, "_Release")
			if _, ok := releases[p]; !ok {
				releases[p] = n
			}
		default:
			base, comp := n, ""
			for _, c := range listCompressions {
				if strings.HasSuffix(n, c) {
					base, comp = strings.TrimSuffix(n, c), c
					break
				}
			}
			if id, ok := strings.CutSuffix(base, "_Packages"); ok {
				lists = append(lists, listFile{name: n, id: id, compression: comp})
			}
		}
	}

	want := wantedPackages{} // name -> arch -> installed
	for _, p := range installed {
		if p.Status != "config-files" {
			if want[p.Name] == nil {
				want[p.Name] = map[string]bool{}
			}
			want[p.Name][p.Arch] = true
		}
	}
	versions := map[string]map[string]*listed{} // name\0arch -> version -> lists
	releaseCache := map[string]*releaseInfo{}
	out := make([]model.AptList, 0, len(lists))
	for _, lf := range lists {
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("read apt lists: %w", err)
		}
		al := model.AptList{ID: lf.id}
		if prefix, ok := longestPrefix(releases, lf.id); ok {
			rel, cached := releaseCache[prefix]
			if !cached {
				rel, err = readRelease(fsys, path.Join(dir, releases[prefix]))
				if err != nil {
					warnf("release file of %s unreadable: %v", lf.id, err)
				}
				releaseCache[prefix] = rel
			}
			rel.applyTo(&al)
			al.Component, al.Architecture = splitComponent(strings.TrimPrefix(lf.id, prefix+"_"))
		} else {
			warnf("no Release file found for list %s", lf.id)
		}
		full := path.Join(dir, lf.name)
		if fi, err := fs.Stat(fsys, full); err == nil {
			al.ModifiedAt = fi.ModTime().UTC()
		}
		if err := readPackagesList(fsys, full, lf.compression, lf.id, maxListBytes, want, versions); err != nil {
			al.Error = err.Error()
			warnf("list %s unreadable, its versions are missing: %v", lf.id, err)
		}
		out = append(out, al)
	}
	if len(lists) == 0 {
		warnf("no package lists in %s (apt-get update has not run or lists were cleaned): availability is unknown", aptListsPath)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, availableFrom(versions), nil
}

func longestPrefix(prefixes map[string]string, id string) (string, bool) {
	best := ""
	for p := range prefixes {
		if strings.HasPrefix(id, p+"_") && len(p) > len(best) {
			best = p
		}
	}
	return best, best != ""
}

// splitComponent turns "main_binary-amd64" into ("main", "amd64");
// "updates_main_binary-amd64" into ("updates/main", "amd64").
func splitComponent(rest string) (component, arch string) {
	i := strings.LastIndex(rest, "_binary-")
	if i < 0 {
		return strings.ReplaceAll(rest, "_", "/"), ""
	}
	return strings.ReplaceAll(rest[:i], "_", "/"), rest[i+len("_binary-"):]
}

const maxListBytes = 512 << 20 // uncompressed; Ubuntu universe is ~100 MB

// wantedPackages maps name -> arch -> true. Two levels so that a lookup with
// byte slices from the parser (want[string(b)]) does not allocate.
type wantedPackages map[string]map[string]bool

// listFields are the only fields read from Packages lists; every other line
// of these (large) files is skipped without allocation.
// Phased-Update-Percentage (Ubuntu's phased updates, apt_preferences(5)):
// an integer from 0 to 100.
var listFields = []string{"Package", "Version", "Architecture", "Phased-Update-Percentage"}

// listed is where one version of a package appears.
type listed struct {
	ids []string
	// phased: the lowest Phased-Update-Percentage of the version in its
	// lists, -1 if none gives one.
	phased int
}

func readPackagesList(fsys fs.FS, name, compression, id string, limit int64, want wantedPackages, versions map[string]map[string]*listed) error {
	f, err := fsys.Open(name)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	switch compression {
	case "":
	case ".gz":
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		defer func() { _ = gz.Close() }()
		r = gz
	case ".lz4":
		r = lz4.NewReader(f)
	default:
		return fmt.Errorf("unsupported compression %s", strings.TrimPrefix(compression, "."))
	}
	// A list over the limit fails instead of being cut off: io.LimitReader
	// would end it early and silently drop the packages after the cut.
	r = newBoundedReader(r, "list (uncompressed)", limit)
	err = deb822.ParseRaw(r, listFields, func(p deb822.RawParagraph) error {
		if !want[string(p[0])][string(p[2])] {
			return nil // not installed: the common case, no allocation
		}
		key := string(p[0]) + "\x00" + string(p[2])
		v := string(p[1])
		if versions[key] == nil {
			versions[key] = map[string]*listed{}
		}
		l := versions[key][v]
		if l == nil {
			l = &listed{phased: -1}
			versions[key][v] = l
		}
		l.ids = append(l.ids, id)
		// A value that is not an integer from 0 to 100 is ignored: one odd
		// field does not make the list's versions unknown.
		if n, err := strconv.Atoi(string(p[3])); p[3] != nil && err == nil && n >= 0 && n <= 100 && (l.phased < 0 || n < l.phased) {
			l.phased = n
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	return nil
}

func availableFrom(versions map[string]map[string]*listed) []model.AvailablePackage {
	out := make([]model.AvailablePackage, 0, len(versions))
	for _, key := range sortedKeys(versions) {
		name, arch, _ := strings.Cut(key, "\x00")
		ap := model.AvailablePackage{Name: name, Arch: arch}
		parsed := make([]*debversion.Version, 0, len(versions[key])) // parse once, not per comparison
		for _, v := range sortedKeys(versions[key]) {
			l := versions[key][v]
			sort.Strings(l.ids)
			av := model.AvailableVersion{Version: v, Lists: l.ids}
			if l.phased >= 0 && l.phased < 100 {
				av.Phased = &l.phased
			}
			ap.Versions = append(ap.Versions, av)
			parsed = append(parsed, parseDebVersion(v))
		}
		sort.Stable(newestFirst{ap.Versions, parsed})
		out = append(out, ap)
	}
	return out
}

// debVersionLess compares Debian versions; unparsable versions sort as strings.
func debVersionLess(a, b string) bool {
	return parsedVersionLess(a, b, parseDebVersion(a), parseDebVersion(b))
}

func parseDebVersion(s string) *debversion.Version {
	v, err := debversion.NewVersion(s)
	if err != nil {
		return nil
	}
	return &v
}

func parsedVersionLess(a, b string, va, vb *debversion.Version) bool {
	if va == nil || vb == nil {
		return a < b
	}
	return va.LessThan(*vb)
}

// newestFirst sorts available versions newest first, using versions parsed once.
type newestFirst struct {
	v []model.AvailableVersion
	p []*debversion.Version
}

func (n newestFirst) Len() int { return len(n.v) }
func (n newestFirst) Less(i, j int) bool {
	return parsedVersionLess(n.v[j].Version, n.v[i].Version, n.p[j], n.p[i])
}
func (n newestFirst) Swap(i, j int) {
	n.v[i], n.v[j] = n.v[j], n.v[i]
	n.p[i], n.p[j] = n.p[j], n.p[i]
}

type releaseInfo struct {
	origin, label, suite, codename string
	date, validUntil               *time.Time
	notAutomatic, butAutomatic     bool
}

func (r *releaseInfo) applyTo(al *model.AptList) {
	if r == nil {
		return
	}
	al.Origin, al.Label, al.Suite, al.Codename = r.origin, r.label, r.suite, r.codename
	al.ReleaseDate, al.ValidUntil = r.date, r.validUntil
	al.NotAutomatic, al.ButAutomaticUpgrades = r.notAutomatic, r.butAutomatic
}

const maxReleaseSize = 16 << 20

func readRelease(fsys fs.FS, name string) (*releaseInfo, error) {
	b, err := rootfs.ReadFile(fsys, name, maxReleaseSize)
	if err != nil {
		return nil, err
	}
	b = stripClearsign(b)
	var info *releaseInfo
	err = deb822.Parse(bytes.NewReader(b), []string{"Origin", "Label", "Suite", "Codename", "Date", "Valid-Until", "NotAutomatic", "ButAutomaticUpgrades"}, func(p deb822.Paragraph) error {
		if info != nil {
			return nil // only the first paragraph describes the release
		}
		info = &releaseInfo{
			origin:       p.Get("Origin"),
			label:        p.Get("Label"),
			suite:        p.Get("Suite"),
			codename:     p.Get("Codename"),
			date:         parseReleaseDate(p.Get("Date")),
			validUntil:   parseReleaseDate(p.Get("Valid-Until")),
			notAutomatic: strings.EqualFold(p.Get("NotAutomatic"), "yes"),
			butAutomatic: strings.EqualFold(p.Get("ButAutomaticUpgrades"), "yes"),
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path.Base(name), err)
	}
	if info == nil {
		return nil, errors.New("empty release file")
	}
	return info, nil
}

// stripClearsign removes the OpenPGP clear-signature armour (RFC 4880 §7)
// and reverses dash-escaping. The signature is not verified; apt did that.
func stripClearsign(b []byte) []byte {
	if !bytes.HasPrefix(b, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		return b
	}
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), maxReleaseSize)
	inHeader, inBody := true, false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case inHeader:
			if line == "" {
				inHeader, inBody = false, true
			}
		case inBody:
			if strings.HasPrefix(line, "-----BEGIN PGP SIGNATURE-----") {
				return out.Bytes()
			}
			out.WriteString(strings.TrimPrefix(line, "- "))
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

// parseReleaseDate parses Release dates such as "Sat, 11 Jul 2026 10:16:37 UTC"
// and apt's space-padded variant "Tue, 01 Dec 2026  9:58:29 UTC".
func parseReleaseDate(s string) *time.Time {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return nil
	}
	for _, layout := range []string{"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// AptSourcesCollector reads candidate versions from apt's lists.
type AptSourcesCollector struct{ Root fs.FS }

// Name implements Collector.
func (AptSourcesCollector) Name() string { return "aptsources" }

// Deps implements Collector.
func (AptSourcesCollector) Deps() []string { return []string{"dpkg"} }

// Collect implements Collector.
func (c AptSourcesCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	d, ok := DepResult[*DpkgResult](run, "dpkg")
	if !ok {
		if !rootfs.Exists(c.Root, dpkgDir) {
			return nil, Unsupported("not a dpkg-based system")
		}
		return nil, errors.New("requires the dpkg package list, but the dpkg collector did not succeed")
	}
	lists, avail, err := ReadAptLists(ctx, c.Root, d.Packages, run.Warnf)
	if err != nil {
		return nil, err
	}
	return &aptResult{lists: lists, available: avail, sources: ReadAptSources(c.Root)}, nil
}

type aptResult struct {
	lists     []model.AptList
	available []model.AvailablePackage
	sources   []model.AptSource
}

func (r *aptResult) Apply(s *model.Snapshot) {
	s.AptLists, s.Available, s.AptSources = r.lists, r.available, r.sources
}
