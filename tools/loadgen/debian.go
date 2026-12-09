package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/collect/deb822"
	"github.com/ropslabs/provenum/internal/model"
)

// debPkg is a binary package of a Debian Packages index.
type debPkg struct {
	name, arch, version, src, srcVersion string
	priority, section                    string
	security                             bool // from the security archive (Filename pool/updates/…)
}

// debianPool holds real package versions of a Debian release at two dates
// (scripts/loadgen-packages.sh): hosts install the old versions, and apt
// offers the new ones, so the matcher finds what a host that has not been
// upgraded since the old date has open.
type debianPool struct {
	old, cur map[string]debPkg // by name:arch
	core     []string          // required, important and standard: on every host
	rest     []string          // packages of server sections, picked at random
}

// serverSections are the sections hosts pick their other packages from,
// so that a simulated server has libraries, daemons and tools, not games.
var serverSections = map[string]bool{
	"libs": true, "python": true, "perl": true, "devel": true, "utils": true, "net": true, "admin": true, "text": true,
	"misc": true, "php": true, "web": true, "httpd": true, "mail": true, "interpreters": true, "editors": true,
	"database": true, "shells": true, "vcs": true, "kernel": true,
}

// desktopSources are browser engines and office suites: on desktops, not on
// servers, and each brings hundreds of advisories (chromium alone made a
// quarter of all findings in a first run before they were left out).
var desktopSources = map[string]bool{
	"chromium": true, "firefox-esr": true, "thunderbird": true, "webkit2gtk": true, "wpewebkit": true,
	"qtwebengine-opensource-src": true, "libreoffice": true,
}

// loadDebianPool reads Packages indices (plain or .gz); the highest version
// of a package across the files of one date counts.
func loadDebianPool(oldFiles, curFiles []string) (*debianPool, error) {
	p := &debianPool{}
	var err error
	if p.old, err = readIndices(oldFiles); err != nil {
		return nil, err
	}
	if p.cur, err = readIndices(curFiles); err != nil {
		return nil, err
	}
	for _, k := range slices.Sorted(maps.Keys(p.old)) {
		d := p.old[k]
		switch {
		case d.priority == "required" || d.priority == "important" || d.priority == "standard":
			p.core = append(p.core, k)
		case serverSections[d.section] && !desktopSources[d.src]:
			p.rest = append(p.rest, k)
		}
	}
	if len(p.core)+len(p.rest) == 0 {
		return nil, fmt.Errorf("no packages in %s", strings.Join(oldFiles, ", "))
	}
	return p, nil
}

func readIndices(files []string) (map[string]debPkg, error) {
	out := map[string]debPkg{}
	for _, name := range files {
		if err := readIndex(name, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

var indexFields = []string{"Package", "Source", "Version", "Architecture", "Priority", "Section", "Filename"}

func readIndex(name string, out map[string]debPkg) error {
	f, err := os.Open(name)
	if err != nil {
		return fmt.Errorf("packages index: %w", err)
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = bufio.NewReader(f)
	if strings.HasSuffix(name, ".gz") {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		defer func() { _ = zr.Close() }()
		r = zr
	}
	err = deb822.Parse(r, indexFields, func(p deb822.Paragraph) error {
		d := debPkg{name: p.Get("Package"), arch: p.Get("Architecture"), version: p.Get("Version"), priority: p.Get("Priority"),
			security: strings.HasPrefix(p.Get("Filename"), "pool/updates/")}
		if d.name == "" || d.version == "" || d.arch == "" {
			return nil
		}
		_, d.section, _ = strings.Cut(p.Get("Section"), "/") // contrib/net → net
		if d.section == "" {
			d.section = p.Get("Section")
		}
		d.src, d.srcVersion = sourceOf(p.Get("Source"), d.name, d.version)
		key := d.name + ":" + d.arch
		if prev, ok := out[key]; ok && !newer(d.version, prev.version) {
			return nil
		}
		out[key] = d
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// sourceOf parses a Source field ("openssl" or "openssl (3.0.11-1)"), as
// dpkg does.
func sourceOf(field, bin, version string) (string, string) {
	field = strings.TrimSpace(field)
	if field == "" {
		return bin, version
	}
	name, rest, ok := strings.Cut(field, " ")
	rest = strings.TrimSpace(rest)
	if ok && strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
		return name, strings.TrimSpace(rest[1 : len(rest)-1])
	}
	return name, version
}

func newer(a, b string) bool {
	va, err1 := debversion.NewVersion(a)
	vb, err2 := debversion.NewVersion(b)
	if err1 != nil || err2 != nil {
		return a > b
	}
	return va.GreaterThan(vb)
}

// debHost is the Debian part of a simulated host: which packages it has and
// at which version.
type debHost struct {
	keys    []string
	patched map[string]bool // upgraded to the current version
}

// pick chooses n packages: every core package, the rest at random. A share
// of them (patched) is already at the current version.
func (p *debianPool) pick(rng *rand.Rand, n int, patched float64) *debHost {
	h := &debHost{keys: append([]string{}, p.core...), patched: map[string]bool{}}
	for _, i := range rng.Perm(len(p.rest)) {
		if len(h.keys) >= n {
			break
		}
		h.keys = append(h.keys, p.rest[i])
	}
	slices.Sort(h.keys)
	for _, k := range h.keys {
		if rng.Float64() < patched {
			h.patched[k] = true
		}
	}
	return h
}

// upgrade moves up to n random packages to the current version, as an
// apt upgrade of some packages does.
func (h *debHost) upgrade(rng *rand.Rand, n int) {
	for range n {
		h.patched[h.keys[rng.IntN(len(h.keys))]] = true
	}
}

// packages returns what dpkg reports and what apt offers.
func (p *debianPool) packages(h *debHost) ([]model.Package, []model.AvailablePackage) {
	pkgs := make([]model.Package, 0, len(h.keys))
	var avail []model.AvailablePackage
	for _, k := range h.keys {
		d := p.old[k]
		cur, hasCur := p.cur[k]
		if h.patched[k] && hasCur {
			d = cur
		}
		pkgs = append(pkgs, model.Package{Name: d.name, Arch: d.arch, Version: d.version, SourceName: d.src,
			SourceVersion: d.srcVersion, Status: "installed", Want: "install"})
		if hasCur {
			list := "main"
			if cur.security {
				list = "security"
			}
			avail = append(avail, model.AvailablePackage{Name: cur.name, Arch: cur.arch,
				Versions: []model.AvailableVersion{{Version: cur.version, Lists: []string{list}}}})
		}
	}
	return pkgs, avail
}
