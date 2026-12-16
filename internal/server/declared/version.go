package declared

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Version is an upstream version, compared by upstream's rules, not
// Debian's: release numbers (missing ones are zero, so 8.3 is 8.3.0), then
// a pre-release (8.4.0RC1, 3.14.0a2, 27.0.0-alpha.0.3, 28-ea) before its
// release, then a build number (Java's 21.0.5+11), compared only when both
// versions have one.
type Version struct {
	Release []int
	// Pre is the pre-release rank (preNone without one) and PreNum its
	// numbers.
	Pre    int
	PreNum []int
	// Build is the build number, -1 without one.
	Build int
}

// Pre-release ranks, in order.
const (
	preDev = iota
	preAlpha
	preBeta
	preRC
	preNone
)

var preRanks = map[string]int{
	"dev": preDev, "alpha": preAlpha, "a": preAlpha, "beta": preBeta, "b": preBeta, "ea": preBeta, "pre": preBeta,
	"preview": preBeta, "rc": preRC, "c": preRC,
}

// ErrVersion is returned for a value that is not a version.
var ErrVersion = errors.New("not a version")

var (
	epochRE    = regexp.MustCompile(`^[0-9]+:`)
	revisionRE = regexp.MustCompile(`-[0-9].*$`) // a Debian or RPM revision: -1.pgdg12+1, -1.el9
	releaseRE  = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)(.*)$`)
	preRE      = regexp.MustCompile(`^(?i)(dev|alpha|beta|preview|pre|rc|ea|a|b|c)[.-]?([0-9]+(?:\.[0-9]+)*)?$`)
	// Java 8: 8u432-b06, 1.8.0_432-b06 (jdk/jre prefixes already gone).
	java8RE = regexp.MustCompile(`^(?:1\.)?8(?:u|\.0_)([0-9]+)(?:-b([0-9]+))?$`)
)

// Parse reads a version as product declares it: "8.3.11", "jdk-21.0.5+11",
// "jdk8u432-b06", "17.2-1.pgdg120+1", "1:11.4.4+maria~ubu2404",
// "8.4.3-1.el9", "27.0.0-alpha.0.3.0". The same rules read a searched
// version, so "jdk-21.0.5+11" and "21.0.5+11" are the same.
func Parse(product, s string) (Version, error) {
	raw := s
	s = strings.TrimSpace(s)
	s = epochRE.ReplaceAllString(s, "")
	if product == "java" {
		s = strings.TrimPrefix(strings.TrimPrefix(s, "jdk"), "jre")
		s = strings.TrimPrefix(s, "-")
		if m := java8RE.FindStringSubmatch(s); m != nil {
			v := Version{Release: []int{8, 0, atoi(m[1])}, Pre: preNone, Build: -1}
			if m[2] != "" {
				v.Build = atoi(m[2])
			}
			return v, nil
		}
	}
	if i := strings.Index(s, "+maria"); i > 0 {
		s = s[:i] // MariaDB's packages: 11.4.4+maria~ubu2404
	}
	s = revisionRE.ReplaceAllString(s, "")
	m := releaseRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("%w: %q", ErrVersion, raw)
	}
	v := Version{Pre: preNone, Build: -1}
	for _, p := range strings.Split(m[1], ".") {
		v.Release = append(v.Release, atoi(p))
	}
	rest := m[2]
	if before, build, ok := strings.Cut(rest, "+"); ok {
		n, err := strconv.Atoi(build)
		if err != nil {
			return Version{}, fmt.Errorf("%w: %q", ErrVersion, raw)
		}
		v.Build, rest = n, before
	}
	rest = strings.TrimLeft(rest, "-.~_")
	if rest != "" {
		pm := preRE.FindStringSubmatch(rest)
		if pm == nil {
			return Version{}, fmt.Errorf("%w: %q", ErrVersion, raw)
		}
		v.Pre = preRanks[strings.ToLower(pm[1])]
		if pm[2] != "" {
			for _, p := range strings.Split(pm[2], ".") {
				v.PreNum = append(v.PreNum, atoi(p))
			}
		}
	}
	return v, nil
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 1<<31 - 1 // digits only, so too large: keep it last
	}
	return n
}

// Compare compares a and b: -1, 0 or 1.
func Compare(a, b Version) int {
	if c := compareInts(a.Release, b.Release); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Pre, b.Pre); c != 0 {
		return c
	}
	if c := compareInts(a.PreNum, b.PreNum); c != 0 {
		return c
	}
	if a.Build >= 0 && b.Build >= 0 {
		return cmp.Compare(a.Build, b.Build)
	}
	return 0
}

// compareInts compares number lists, missing numbers being zero.
func compareInts(a, b []int) int {
	for i := range max(len(a), len(b)) {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// String writes the version back: 21.0.5+11, 8.4.0rc1.
func (v Version) String() string {
	var b strings.Builder
	for i, n := range v.Release {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.Itoa(n))
	}
	if v.Pre != preNone {
		b.WriteString(preNames[v.Pre])
		for i, n := range v.PreNum {
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(strconv.Itoa(n))
		}
	}
	if v.Build >= 0 {
		b.WriteString("+" + strconv.Itoa(v.Build))
	}
	return b.String()
}

// preNames are the names String writes.
var preNames = [...]string{preDev: "dev", preAlpha: "alpha", preBeta: "beta", preRC: "rc"}

// Ops of a range.
var ops = []string{"<=", ">=", "==", "<", ">", "="}

// Bound is one bound of a version range: an operator and a version.
type Bound struct {
	Op      string // <, <=, >, >=, =
	Version string
}

// SplitOp splits "<=8.3.11" into "<=" and "8.3.11"; op is "" without one.
func SplitOp(s string) (op, version string) {
	for _, o := range ops {
		if v, ok := strings.CutPrefix(s, o); ok {
			if o == "==" {
				o = "="
			}
			return o, v
		}
	}
	return "", s
}

// Satisfies reports whether a comparison result (-1, 0, 1 of a version
// against the bound's) meets the operator.
func Satisfies(c int, op string) bool {
	switch op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	}
	return c == 0
}

// InRange reports whether the declared version v of product meets every
// bound; ok is false when v or a bound cannot be read.
func InRange(product, v string, bounds []Bound) (in, ok bool) {
	have, err := Parse(product, v)
	if err != nil {
		return false, false
	}
	in = true
	for _, b := range bounds {
		want, err := Parse(product, b.Version)
		if err != nil {
			return false, false
		}
		in = in && Satisfies(Compare(have, want), b.Op)
	}
	return in, true
}

// CompareTo compares the declared version v of product with a searched
// version: "<", "=", ">", or "" when either cannot be read.
func CompareTo(product, v, searched string) string {
	a, err := Parse(product, v)
	if err != nil {
		return ""
	}
	b, err := Parse(product, searched)
	if err != nil {
		return ""
	}
	return []string{"<", "=", ">"}[Compare(a, b)+1]
}

// Readable reports whether s reads as a version of some product (generic
// or Java rules).
func Readable(s string) bool {
	return slices.ContainsFunc([]string{"", "java"}, func(p string) bool {
		_, err := Parse(p, s)
		return err == nil
	})
}
