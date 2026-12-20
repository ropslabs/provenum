package actions

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/imageref"
	"github.com/ropslabs/provenum/internal/server/store"
)

// The operator's watchlist (ADR 0015): a watched CVE, package or image
// with an open finding is an alert, P1, and P0 when in CISA KEV.
//
// A package entry is a source package name, or a pattern with "*" (any
// characters) and "?" (one): "openssl", "php*". It covers every binary
// package built from the source, so one entry holds across releases that
// rename them (libssl3 on bookworm, libssl3t64 on trixie). A binary entry
// watches one binary package (or a pattern of binary names) only; the API
// turns a package entry that names a binary package into its source
// (ResolveWatch), so a binary entry is always chosen explicitly. A binary
// entry also matches the name with "t64" appended: Debian 13 and Ubuntu
// 24.04 renamed the libraries of the 64-bit time_t transition (libssl3 is
// libssl3t64 there), so "libssl3" watches the same library on every
// release (demo, 2026-12-20). An image
// entry is a name, reference pattern or digest ("nginx", "php:*",
// "sha256:…") and watches every open finding in the containers of a
// matching image, by the search's rules (imageref.Pattern).

var (
	cveRE     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	packageRE = regexp.MustCompile(`^[a-z0-9*?][a-z0-9+.*?-]{0,99}$`)
	imageRE   = regexp.MustCompile(`^[A-Za-z0-9*?][A-Za-z0-9._:/@*?-]{0,254}$`)
)

// ErrWatchValue is returned for a watchlist value that is not valid for
// its kind.
var ErrWatchValue = errors.New("invalid watchlist value")

// NormalizeWatch checks a watchlist value of a kind and returns it in its
// stored form (a CVE ID in upper case).
func NormalizeWatch(kind, value string) (string, error) {
	v := strings.TrimSpace(value)
	switch kind {
	case store.WatchCVE:
		v = strings.ToUpper(v)
		if !cveRE.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not a CVE ID (CVE-2024-4577)", ErrWatchValue, value)
		}
	case store.WatchPackage, store.WatchBinary:
		if !packageRE.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not a package name or pattern (php8.2, php*): lower case letters, digits, + . - and the wildcards * ?", ErrWatchValue, value)
		}
	case store.WatchImage:
		if !imageRE.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not an image reference or pattern (php:*, nginx:1.27)", ErrWatchValue, value)
		}
	default:
		return "", fmt.Errorf("%w: unknown kind %q (cve, package, binary or image)", ErrWatchValue, kind)
	}
	if kind != store.WatchCVE && len(strings.Trim(v, "*?")) < 2 && strings.ContainsAny(v, "*?") {
		return "", fmt.Errorf("%w: the pattern %q would watch nearly everything; name at least two characters", ErrWatchValue, value)
	}
	return v, nil
}

// WatchLabel names an entry in reasons and lists: "CVE-2024-4577",
// "package openssl", "binary package libssl3", "image php:*".
func WatchLabel(e store.WatchEntry) string {
	switch e.Kind {
	case store.WatchCVE:
		return e.Value
	case store.WatchBinary:
		return "binary package " + e.Value
	}
	return e.Kind + " " + e.Value
}

// Resolution is how ResolveWatch turned a package entry into its stored
// form.
type Resolution struct {
	Entry store.WatchEntry
	// From is the binary package name asked for when the entry watches its
	// source instead ("libssl3" for package openssl).
	From string
	// Note is said to the operator: "libssl3 → watching source openssl".
	Note string
}

// ErrWatchAmbiguous is returned for a binary package name that is built
// from more than one source package on the hosts.
var ErrWatchAmbiguous = errors.New("ambiguous package name")

// PackageSourcer looks up source packages (store.Store implements it).
type PackageSourcer interface {
	PackageSources(ctx context.Context, name string) (isSource bool, sources []string, err error)
}

// ResolveWatch turns a package entry that names a binary package into an
// entry for its source package (decided 2026-12-14): watching libssl3
// watches openssl, so the entry still holds on a release that renames the
// binary package. A source name, a pattern and every other kind are kept.
// A name no host has a package of is kept as a source name, and the note
// says so.
func ResolveWatch(ctx context.Context, src PackageSourcer, e store.WatchEntry) (Resolution, error) {
	r := Resolution{Entry: e}
	if e.Kind != store.WatchPackage || strings.ContainsAny(e.Value, "*?") {
		return r, nil
	}
	isSource, sources, err := src.PackageSources(ctx, e.Value)
	switch {
	case err != nil:
		return r, err
	case isSource:
		return r, nil
	case len(sources) == 0:
		r.Note = fmt.Sprintf("no host has a package called %s yet; watching it as a source package name", e.Value)
	case len(sources) == 1:
		r.From, r.Entry.Value = e.Value, sources[0]
		r.Note = fmt.Sprintf("%s → watching source %s", e.Value, sources[0])
	default:
		return r, fmt.Errorf("%w: %s is built from %s on your hosts; watch one of these source packages, or this binary package only",
			ErrWatchAmbiguous, e.Value, strings.Join(sources, " and "))
	}
	return r, nil
}

// Watchlist matches findings against the watchlist entries.
type Watchlist struct {
	entries []store.WatchEntry
	cves    map[string][]int // CVE ID -> index into entries
	pkgs    []watchPattern   // source packages
	bins    []watchPattern   // binary packages
	images  []imagePattern
}

type imagePattern struct {
	i int
	p imageref.Pattern
}

type watchPattern struct {
	i     int
	exact string         // a name without wildcards
	re    *regexp.Regexp // otherwise
	// t64: a binary package entry, which also matches the name with
	// "t64" appended (the 64-bit time_t rename).
	t64 bool
}

// NewWatchlist compiles the entries; nil for none.
func NewWatchlist(entries []store.WatchEntry) *Watchlist {
	if len(entries) == 0 {
		return nil
	}
	w := &Watchlist{entries: entries, cves: map[string][]int{}}
	for i, e := range entries {
		switch e.Kind {
		case store.WatchCVE:
			w.cves[e.Value] = append(w.cves[e.Value], i)
		case store.WatchPackage:
			w.pkgs = append(w.pkgs, newWatchPattern(i, e.Value))
		case store.WatchBinary:
			p := newWatchPattern(i, e.Value)
			p.t64 = true
			w.bins = append(w.bins, p)
		case store.WatchImage:
			w.images = append(w.images, imagePattern{i: i, p: imageref.Compile(e.Value)})
		}
	}
	return w
}

func newWatchPattern(i int, value string) watchPattern {
	if strings.ContainsAny(value, "*?") {
		return watchPattern{i: i, re: globRE(value)}
	}
	return watchPattern{i: i, exact: value}
}

// globRE turns a pattern with * and ? into an anchored regular expression.
func globRE(pattern string) *regexp.Regexp {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*`, `.*`)
	q = strings.ReplaceAll(q, `\?`, `.`)
	return regexp.MustCompile("^" + q + "$")
}

// Entries are the entries, in list order.
func (w *Watchlist) Entries() []store.WatchEntry {
	if w == nil {
		return nil
	}
	return w.entries
}

// Match returns the entries a host's finding matches, in list order: its
// advisory, its source package, or one of its binary packages.
func (w *Watchlist) Match(f store.Finding) []store.WatchEntry {
	return w.match(f, nil)
}

// MatchContainer returns the entries a container's finding matches, in
// list order: as Match, and the image entries of the container's image.
func (w *Watchlist) MatchContainer(f store.Finding, c ContainerInfo) []store.WatchEntry {
	return w.match(f, &c)
}

// MatchImage returns the image entries a container's image matches, in
// list order.
func (w *Watchlist) MatchImage(c ContainerInfo) []store.WatchEntry {
	if w == nil {
		return nil
	}
	var out []store.WatchEntry
	for _, p := range w.images {
		if p.p.Match(c.Image, c.ImageID, c.RepoDigests) {
			out = append(out, w.entries[p.i])
		}
	}
	return out
}

func (w *Watchlist) match(f store.Finding, c *ContainerInfo) []store.WatchEntry {
	if w == nil {
		return nil
	}
	var idx []int
	if c != nil {
		for _, p := range w.images {
			if p.p.Match(c.Image, c.ImageID, c.RepoDigests) {
				idx = append(idx, p.i)
			}
		}
	}
	idx = append(idx, w.cves[f.Advisory]...)
	for _, p := range w.pkgs {
		if p.matches(f.Source) {
			idx = append(idx, p.i)
		}
	}
	for _, p := range w.bins {
		if binaryMatches(p, f.Binaries) {
			idx = append(idx, p.i)
		}
	}
	if len(idx) == 0 {
		return nil
	}
	out := make([]store.WatchEntry, 0, len(idx))
	for _, i := range idx {
		out = append(out, w.entries[i])
	}
	// List order: the image and CVE entries were appended first.
	slices.SortFunc(out, func(a, b store.WatchEntry) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (p watchPattern) matches(name string) bool {
	if p.match(name) {
		return true
	}
	base, renamed := strings.CutSuffix(name, t64Suffix)
	return p.t64 && renamed && base != "" && p.match(base)
}

func (p watchPattern) match(name string) bool {
	if p.re != nil {
		return p.re.MatchString(name)
	}
	return name == p.exact
}

// t64Suffix is what Debian's 64-bit time_t transition appended to the
// names of the libraries it renamed (libssl3 → libssl3t64; Debian 13,
// Ubuntu 24.04).
const t64Suffix = "t64"

// WatchAlso says what else a binary package entry matches, for the
// watchlist: "also libssl3t64 (renamed for 64-bit time_t)"; "" when
// nothing (other kinds, a name already ending in t64, a pattern ending in
// "*", which names them anyway).
func WatchAlso(e store.WatchEntry) string {
	switch {
	case e.Kind != store.WatchBinary || strings.HasSuffix(e.Value, t64Suffix) || strings.HasSuffix(e.Value, "*"):
		return ""
	case strings.ContainsAny(e.Value, "*?"):
		return "also the names with t64 appended (renamed for 64-bit time_t)"
	}
	return "also " + e.Value + t64Suffix + " (renamed for 64-bit time_t)"
}

func binaryMatches(p watchPattern, bs []store.FindingBinary) bool {
	for _, b := range bs {
		if p.matches(b.Name) {
			return true
		}
	}
	return false
}

// watchReason is the reason of a watched finding: "on the watchlist:
// CVE-2024-4577, package php8.2".
func watchReason(es []store.WatchEntry) string {
	labels := make([]string, 0, len(es))
	for _, e := range es {
		labels = append(labels, WatchLabel(e))
	}
	return "on the watchlist: " + strings.Join(labels, ", ")
}
