package actions

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// The operator's watchlist (ADR 0015): a watched CVE, package or image
// with an open finding is an alert, P1, and P0 when in CISA KEV.
//
// A package entry is a source or binary package name, or a pattern with
// "*" (any characters) and "?" (one): "php8.2", "php*". An image entry is
// a reference pattern ("php:*"); container findings come with container
// package matching (ROADMAP M4 step 2.5), so image entries match nothing
// yet and say so.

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
	case store.WatchPackage:
		if !packageRE.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not a package name or pattern (php8.2, php*): lower case letters, digits, + . - and the wildcards * ?", ErrWatchValue, value)
		}
	case store.WatchImage:
		if !imageRE.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not an image reference or pattern (php:*, nginx:1.27)", ErrWatchValue, value)
		}
	default:
		return "", fmt.Errorf("%w: unknown kind %q (cve, package or image)", ErrWatchValue, kind)
	}
	if kind != store.WatchCVE && len(strings.Trim(v, "*?")) < 2 && strings.ContainsAny(v, "*?") {
		return "", fmt.Errorf("%w: the pattern %q would watch nearly everything; name at least two characters", ErrWatchValue, value)
	}
	return v, nil
}

// WatchLabel names an entry in reasons and lists: "CVE-2024-4577",
// "package php8.2", "image php:*".
func WatchLabel(e store.WatchEntry) string {
	if e.Kind == store.WatchCVE {
		return e.Value
	}
	return e.Kind + " " + e.Value
}

// Watchlist matches findings against the watchlist entries.
type Watchlist struct {
	entries []store.WatchEntry
	cves    map[string][]int // CVE ID -> index into entries
	pkgs    []watchPattern
}

type watchPattern struct {
	i     int
	exact string         // a name without wildcards
	re    *regexp.Regexp // otherwise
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
			p := watchPattern{i: i}
			if strings.ContainsAny(e.Value, "*?") {
				p.re = globRE(e.Value)
			} else {
				p.exact = e.Value
			}
			w.pkgs = append(w.pkgs, p)
		}
	}
	return w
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

// Match returns the entries a finding matches, in list order: its
// advisory, or its source package or one of its binary packages.
func (w *Watchlist) Match(f store.Finding) []store.WatchEntry {
	if w == nil {
		return nil
	}
	var idx []int
	idx = append(idx, w.cves[f.Advisory]...)
	for _, p := range w.pkgs {
		if p.matches(f.Source) || binaryMatches(p, f.Binaries) {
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
	// List order: the CVE entries were appended first.
	slices.SortFunc(out, func(a, b store.WatchEntry) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (p watchPattern) matches(name string) bool {
	if p.re != nil {
		return p.re.MatchString(name)
	}
	return name == p.exact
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
