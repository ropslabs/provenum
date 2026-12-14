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
	Version string
}

// ErrQuery is returned for a search that cannot be run.
var ErrQuery = errors.New("invalid search")

var (
	cveRE     = regexp.MustCompile(`^(?i)CVE-[0-9]{4}-[0-9]{4,19}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9*?][A-Za-z0-9+._@*?-]{0,127}$`)
	imageRE   = regexp.MustCompile(`^[A-Za-z0-9*?][A-Za-z0-9._:/@*?-]{0,254}$`)
	versionRE = regexp.MustCompile(`^[0-9A-Za-z.+~:-]{1,64}$`)
)

// Parse reads a search: "php", "openssl 3.0.15", "nginx:1.27*",
// "sha256:…", "CVE-2024-4577".
func Parse(text string) (Query, error) {
	f := strings.Fields(text)
	switch {
	case len(f) == 0:
		return Query{}, fmt.Errorf("%w: search for a package, image, unit or process name, or a CVE", ErrQuery)
	case len(f) > 2:
		return Query{}, fmt.Errorf("%w: search for one name, optionally with a version (openssl 3.0.15)", ErrQuery)
	}
	q := Query{Term: f[0]}
	if len(f) == 2 {
		q.Version = f[1]
		if !versionRE.MatchString(q.Version) {
			return Query{}, fmt.Errorf("%w: %q is not a version (3.0.15, 1:2.38.1-5)", ErrQuery, q.Version)
		}
		if _, err := debversion.NewVersion(q.Version); err != nil {
			return Query{}, fmt.Errorf("%w: %q is not a version (3.0.15, 1:2.38.1-5)", ErrQuery, q.Version)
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

// upstream drops the Debian revision: 1:3.0.15-1~deb12u1 -> 1:3.0.15.
func upstream(v string) string {
	if i := strings.LastIndex(v, "-"); i > 0 {
		return v[:i]
	}
	return v
}
