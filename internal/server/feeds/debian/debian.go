// Package debian parses the Debian Security Tracker's JSON export (ADR 0009).
//
// Source: https://security-tracker.debian.org/tracker/data/json, the data of
// the Debian Security Team's tracker (security-tracker.debian.org). Format
// checked on 2026-12-06: 98 MB (16 MB served with Content-Encoding gzip),
// Last-Modified but no ETag; 4,262 source packages, 86,782 advisories
// (85,736 CVE-…, 1,046 TEMP-…), 302,952 release rows for bookworm, trixie,
// forky and sid. The data carries no licence statement; the repository
// holds only synthetic fixtures (ADR 0009).
//
// Structure:
//
//	{source: {advisory: {description, scope, debianbug,
//	  releases: {codename: {status, repositories: {suite: version},
//	    fixed_version, urgency, nodsa, nodsa_reason, next_point_update}}}}}
//
// One row is kept per source package, advisory and release, for the
// releases the caller selects. Descriptions, scope and bug numbers are not
// kept. Of the repository versions only the newest of the release's own
// suites is (RepoVersion: "<codename>" and "<codename>-security", the only
// suites the export names, checked on 2026-12-15): Debian's current version
// of the source in the release, which tells a package of another repository
// apart (ADR 0015, section 2). Unknown fields are ignored, so that new
// ones do not break the import.
//
// Releases with security support are the ones whose rows name a
// "<codename>-security" suite in their repositories: on 2026-12-06 bookworm
// and trixie, not forky (testing) and sid (unstable). Parse reports them, so
// that the releases to import follow Debian's data without a code change.
//
// TEMP-… advisories are issues without a CVE ID yet. They are kept as
// advisory IDs of their own; when Debian assigns a CVE, the TEMP ID leaves
// the feed (ADR 0010).
//
// The feed is untrusted input (ADR 0011): the caller bounds its size, and
// the parser bounds the number of rows and the length of every kept field.
// Invalid rows are dropped and counted.
package debian

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/server/store"
)

// URL is the tracker's JSON export.
const URL = "https://security-tracker.debian.org/tracker/data/json"

// MaxRows bounds the rows of one export; it had 302,952 on 2026-12-06.
const MaxRows = 5_000_000

const (
	maxNameLen    = 128
	maxVersionLen = 256
	maxNoteLen    = 500
)

var (
	// Debian policy 5.6.1, source package names.
	sourcePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	// CVE IDs, and the tracker's IDs for issues without one:
	// TEMP-<Debian bug number, 7 digits, 0000000 if none>-<6 hex digits>.
	advisoryPattern = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,9}|TEMP-[0-9]{7}-[0-9A-F]{6})$`)
	releasePattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// not yet assigned, unimportant, low, medium, high, end-of-life
	urgencyPattern = regexp.MustCompile(`^[a-z][a-z0-9 *-]{0,39}$`)
	reasonPattern  = regexp.MustCompile(`^[a-z-]{0,32}$`)
)

type entry struct {
	Releases map[string]json.RawMessage `json:"releases"`
}

type release struct {
	Repositories    map[string]json.RawMessage `json:"repositories"`
	Status          string                     `json:"status"`
	FixedVersion    string                     `json:"fixed_version"`
	Urgency         string                     `json:"urgency"`
	NoDSA           string                     `json:"nodsa"`
	NoDSAReason     string                     `json:"nodsa_reason"`
	NextPointUpdate bool                       `json:"next_point_update"`
}

// Result counts what Parse read.
type Result struct {
	Records  int64    // rows passed to emit
	Dropped  int64    // invalid or duplicate rows of selected releases
	Skipped  int64    // rows of releases not selected
	Releases []string // selected releases with at least one valid row, sorted
	// Supported are the releases with a "<codename>-security" suite, sorted.
	Supported []string
}

// Parse reads an export from r and passes every valid row of the releases
// that keep selects (all if keep is nil) to emit. It fails on malformed JSON
// and on more than MaxRows rows.
func Parse(r io.Reader, keep func(release string) bool, emit func(store.DebianAdvisory) error) (Result, error) {
	return parse(r, keep, emit, MaxRows)
}

// Only selects the given releases.
func Only(releases []string) func(string) bool {
	return func(r string) bool { return slices.Contains(releases, r) }
}

func parse(r io.Reader, keep func(string) bool, emit func(store.DebianAdvisory) error, maxRows int64) (Result, error) {
	if keep == nil {
		keep = func(string) bool { return true }
	}
	p := parser{keep: keep, emit: emit, maxRows: maxRows, seen: map[string]bool{}, releases: map[string]bool{}, supported: map[string]bool{}}
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return p.res, err
	}
	for dec.More() {
		source, err := nextKey(dec)
		if err != nil {
			return p.res, err
		}
		if err := p.source(dec, source); err != nil {
			return p.res, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return p.res, err
	}
	switch _, err := dec.Token(); {
	case err == nil:
		return p.res, errors.New("data after the export")
	case !errors.Is(err, io.EOF):
		return p.res, fmt.Errorf("after the export: %w", err)
	}
	p.res.Releases = sortedKeys(p.releases)
	p.res.Supported = sortedKeys(p.supported)
	return p.res, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

type parser struct {
	keep      func(string) bool
	emit      func(store.DebianAdvisory) error
	maxRows   int64
	res       Result
	seen      map[string]bool // source + " " + advisory
	releases  map[string]bool
	supported map[string]bool
}

func (p *parser) source(dec *json.Decoder, source string) error {
	if err := expectDelim(dec, '{'); err != nil {
		return fmt.Errorf("%q: %w", limit(source), err)
	}
	validSource := len(source) <= maxNameLen && sourcePattern.MatchString(source)
	for dec.More() {
		id, err := nextKey(dec)
		if err != nil {
			return fmt.Errorf("%q: %w", limit(source), err)
		}
		var e entry
		if err := dec.Decode(&e); err != nil {
			var typeErr *json.UnmarshalTypeError
			if !errors.As(err, &typeErr) {
				return fmt.Errorf("%q %q: %w", limit(source), limit(id), err)
			}
			// The entry was read completely; only a field had the wrong type.
			if err := p.drop(1); err != nil {
				return err
			}
			continue
		}
		key := source + " " + id
		if !validSource || !advisoryPattern.MatchString(id) || p.seen[key] {
			n := 0
			for name := range e.Releases {
				if p.keep(name) {
					n++
				}
			}
			if err := p.drop(n); err != nil {
				return err
			}
			continue
		}
		p.seen[key] = true
		if err := p.entry(source, id, e); err != nil {
			return err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return fmt.Errorf("%q: %w", limit(source), err)
	}
	return nil
}

func (p *parser) entry(source, id string, e entry) error {
	// Map order is random; sorted, the rows reach emit in a stable order.
	names := make([]string, 0, len(e.Releases))
	for name := range e.Releases {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		var rel release
		err := json.Unmarshal(e.Releases[name], &rel)
		if err == nil && releasePattern.MatchString(name) {
			if _, ok := rel.Repositories[name+"-security"]; ok {
				p.supported[name] = true
			}
		}
		if !p.keep(name) {
			if err := p.count(); err != nil {
				return err
			}
			p.res.Skipped++
			continue
		}
		if err != nil {
			if err := p.drop(1); err != nil {
				return err
			}
			continue
		}
		row, ok := convert(source, id, name, rel)
		if !ok {
			if err := p.drop(1); err != nil {
				return err
			}
			continue
		}
		if err := p.count(); err != nil {
			return err
		}
		if err := p.emit(row); err != nil {
			return err
		}
		p.res.Records++
		p.releases[name] = true
	}
	return nil
}

func (p *parser) count() error {
	if p.res.Records+p.res.Dropped+p.res.Skipped >= p.maxRows {
		return fmt.Errorf("more than %d rows", p.maxRows)
	}
	return nil
}

func (p *parser) drop(n int) error {
	for range n {
		if err := p.count(); err != nil {
			return err
		}
		p.res.Dropped++
	}
	return nil
}

func convert(source, id, name string, r release) (store.DebianAdvisory, bool) {
	if !releasePattern.MatchString(name) || (!urgencyPattern.MatchString(r.Urgency) && r.Urgency != "") ||
		!reasonPattern.MatchString(r.NoDSAReason) || !validText(r.NoDSA, maxNoteLen) {
		return store.DebianAdvisory{}, false
	}
	switch r.Status {
	case "resolved":
		if !validVersion(r.FixedVersion) {
			return store.DebianAdvisory{}, false
		}
	case "open", "undetermined":
		// A fixed version on an unfixed row contradicts itself.
		if r.FixedVersion != "" {
			return store.DebianAdvisory{}, false
		}
	default:
		return store.DebianAdvisory{}, false
	}
	return store.DebianAdvisory{
		Release: name, Source: source, Advisory: id, Status: r.Status, FixedVersion: r.FixedVersion,
		Urgency: r.Urgency, NoDSA: r.NoDSA, NoDSAReason: r.NoDSAReason, NextPointUpdate: r.NextPointUpdate,
		RepoVersion: repoVersion(name, r.Repositories),
	}, true
}

// repoVersion returns the newest valid version of the release's own suites
// ("bookworm", "bookworm-security"), "" if none is valid. A suite with an
// invalid version is ignored, not the row: the row's status does not
// depend on it.
func repoVersion(release string, repos map[string]json.RawMessage) string {
	var best string
	var bestV debversion.Version
	for _, suite := range []string{release, release + "-security"} {
		var v string
		if raw, ok := repos[suite]; !ok || json.Unmarshal(raw, &v) != nil || v == "0" || !validVersion(v) {
			continue
		}
		pv, err := debversion.NewVersion(v)
		if err != nil {
			continue
		}
		if best == "" || pv.GreaterThan(bestV) {
			best, bestV = v, pv
		}
	}
	return best
}

// validVersion accepts "0" (never affected) and valid Debian versions.
func validVersion(v string) bool {
	if v == "0" {
		return true
	}
	if v == "" || len(v) > maxVersionLen || strings.ContainsFunc(v, isSpaceOrControl) {
		return false
	}
	_, err := debversion.NewVersion(v)
	return err == nil
}

func validText(s string, n int) bool {
	return len(s) <= n && utf8.ValidString(s) && !strings.ContainsFunc(s, isControl)
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

func isSpaceOrControl(r rune) bool { return r == ' ' || isControl(r) }

// limit shortens names from the feed for error messages.
func limit(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("want %q: %w", want, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("want %q, got %q", want, fmt.Sprint(tok))
	}
	return nil
}

func nextKey(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("read key: %w", err)
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("want a key, got %q", fmt.Sprint(tok))
	}
	return key, nil
}
