// Package where answers "where does it run, am I affected?" (ADR 0015,
// section 2): one search over the hosts and their containers by package,
// image, unit, process name or CVE. Every host is accounted for: a match,
// "not installed", or unknown with the reason (principle 8).
package where

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/server/declared"
)

// Kinds of queries.
const (
	KindCVE   = "cve"   // CVE-2024-4577
	KindName  = "name"  // a package, image, unit or process name, or a pattern
	KindImage = "image" // an image reference, tag pattern or digest
)

// Query is a parsed search.
type Query struct {
	Kind string
	// Term is the CVE ID (upper case), the name or pattern, or the image
	// reference.
	Term string
	// Glob: Term has the wildcards * or ?.
	Glob bool
	// Version, for a name: the installed versions are compared with it.
	// With Bounds it is the range as searched (">=8.1,<8.3.11").
	Version string
	// Bounds, for a name: a version range; each match says whether its
	// version is in it.
	Bounds []declared.Bound
}

// Ranged reports whether the search has a version range.
func (q Query) Ranged() bool { return len(q.Bounds) > 0 }

// ErrQuery is returned for a search that cannot be run.
var ErrQuery = errors.New("invalid search")

var (
	cveRE     = regexp.MustCompile(`^(?i)CVE-[0-9]{4}-[0-9]{4,19}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9*?][A-Za-z0-9+._@*?-]{0,127}$`)
	imageRE   = regexp.MustCompile(`^[A-Za-z0-9*?][A-Za-z0-9._:/@*?-]{0,254}$`)
	versionRE = regexp.MustCompile(`^[0-9A-Za-z.+~:_-]{1,64}$`)
)

const maxBounds = 4

// Parse reads a search: "php", "openssl 3.0.15", "php <8.3.11",
// "php >=8.1,<8.3.11", "nginx:1.27*", "sha256:…", "CVE-2024-4577".
func Parse(text string) (Query, error) {
	f := strings.Fields(text)
	if len(f) == 0 {
		return Query{}, fmt.Errorf("%w: search for a package, image, unit or process name, or a CVE", ErrQuery)
	}
	q := Query{Term: f[0]}
	if len(f) > 1 {
		if err := q.parseVersion(f[1:]); err != nil {
			return Query{}, err
		}
	}
	switch {
	case cveRE.MatchString(q.Term):
		q.Kind, q.Term = KindCVE, strings.ToUpper(q.Term)
		if q.Version != "" {
			return Query{}, fmt.Errorf("%w: a CVE is searched without a version", ErrQuery)
		}
		return q, nil
	case strings.ContainsAny(q.Term, ":/"):
		q.Kind = KindImage
		if !imageRE.MatchString(q.Term) {
			return Query{}, fmt.Errorf("%w: %q is not an image reference or pattern (nginx:1.27*, sha256:…)", ErrQuery, q.Term)
		}
		if q.Version != "" {
			return Query{}, fmt.Errorf("%w: an image is searched by its reference (nginx:1.27*), without a version", ErrQuery)
		}
	default:
		q.Kind = KindName
		if !nameRE.MatchString(q.Term) {
			return Query{}, fmt.Errorf("%w: %q is not a package, image, unit or process name (php, nginx.service, php*)", ErrQuery, q.Term)
		}
	}
	q.Glob = strings.ContainsAny(q.Term, "*?")
	if q.Glob && len(strings.Trim(q.Term, "*?")) < 2 {
		return Query{}, fmt.Errorf("%w: the pattern %q would match nearly everything; name at least two characters", ErrQuery, q.Term)
	}
	return q, nil
}

// parseVersion reads what follows the name: one version ("3.0.15"), or a
// range of bounds with operators ("<8.3.11", ">=8.1,<8.3.11",
// ">=8.1 <8.3.11", "< 8.3.11").
func (q *Query) parseVersion(parts []string) error {
	var toks []string
	for _, p := range parts {
		for t := range strings.SplitSeq(p, ",") {
			if t != "" {
				toks = append(toks, t)
			}
		}
	}
	var bounds []string
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if op, v := declared.SplitOp(t); op != "" && v == "" && i+1 < len(toks) {
			t += toks[i+1] // "< 8.3.11"
			i++
		}
		bounds = append(bounds, t)
	}
	if len(bounds) == 1 {
		if op, v := declared.SplitOp(bounds[0]); op == "" {
			if !readableVersion(v) {
				return fmt.Errorf("%w: %q is not a version (3.0.15, 1:2.38.1-5, jdk-21.0.5+11)", ErrQuery, v)
			}
			q.Version = v
			return nil
		}
	}
	if len(bounds) > maxBounds {
		return fmt.Errorf("%w: search for one name, optionally with a version (openssl 3.0.15) or a range (php '>=8.1,<8.3.11')", ErrQuery)
	}
	for _, t := range bounds {
		op, v := declared.SplitOp(t)
		if op == "" {
			return fmt.Errorf("%w: search for one name, optionally with a version (openssl 3.0.15) or a range with an operator before each version (php '>=8.1,<8.3.11')", ErrQuery)
		}
		if !readableVersion(v) {
			return fmt.Errorf("%w: %q is not a version (3.0.15, 1:2.38.1-5, jdk-21.0.5+11)", ErrQuery, v)
		}
		q.Bounds = append(q.Bounds, declared.Bound{Op: op, Version: v})
	}
	parts = parts[:0:0]
	for _, b := range q.Bounds {
		parts = append(parts, b.Op+b.Version)
	}
	q.Version = strings.Join(parts, ",")
	return nil
}

// readableVersion reports whether v reads as a Debian or an upstream
// version.
func readableVersion(v string) bool {
	if !versionRE.MatchString(v) {
		return false
	}
	if _, err := debversion.NewVersion(v); err == nil {
		return true
	}
	return declared.Readable(v)
}

// globRE turns a pattern with * and ? into an anchored regular expression.
func globRE(pattern string) *regexp.Regexp {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*`, `.*`)
	q = strings.ReplaceAll(q, `\?`, `.`)
	return regexp.MustCompile("^" + q + "$")
}

// matcher matches names against a term, exactly or as a pattern.
type matcher struct {
	exact string
	re    *regexp.Regexp
}

func newMatcher(term string, glob bool) matcher {
	if glob {
		return matcher{re: globRE(term)}
	}
	return matcher{exact: term}
}

func (m matcher) match(s string) bool {
	if m.re != nil {
		return m.re.MatchString(s)
	}
	return s == m.exact
}

// compareVersion compares an installed version with the searched one:
// "<", "=" or ">", "" when either is not a version. A searched version
// without a Debian revision ("3.0.15") is compared with the upstream part
// of the installed version, so 3.0.15-1~deb12u1 is "=" 3.0.15.
func compareVersion(installed, searched string) string {
	if searched == "" {
		return ""
	}
	if !strings.Contains(searched, "-") {
		installed = upstream(installed)
		if !strings.Contains(searched, ":") {
			if _, rest, ok := strings.Cut(installed, ":"); ok {
				installed = rest
			}
		}
	}
	a, err := debversion.NewVersion(installed)
	if err != nil {
		return ""
	}
	b, err := debversion.NewVersion(searched)
	if err != nil {
		return ""
	}
	switch {
	case a.LessThan(b):
		return "<"
	case a.GreaterThan(b):
		return ">"
	}
	return "="
}

// debianInRange reports whether an installed Debian version meets every
// bound (each compared as compareVersion does); ok is false when a
// comparison cannot be made.
func debianInRange(installed string, bounds []declared.Bound) (in, ok bool) {
	in = true
	for _, b := range bounds {
		c := compareVersion(installed, b.Version)
		if c == "" {
			return false, false
		}
		in = in && declared.Satisfies(map[string]int{"<": -1, "=": 0, ">": 1}[c], b.Op)
	}
	return in, true
}

// upstream drops the Debian revision: 1:3.0.15-1~deb12u1 -> 1:3.0.15.
func upstream(v string) string {
	if i := strings.LastIndex(v, "-"); i > 0 {
		return v[:i]
	}
	return v
}
