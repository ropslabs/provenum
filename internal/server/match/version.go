package match

import (
	"regexp"
	"strings"

	debversion "github.com/knqyf263/go-deb-version"
)

// parseVersion parses a Debian version; ok is false if it is not one.
func parseVersion(s string) (debversion.Version, bool) {
	v, err := debversion.NewVersion(s)
	return v, err == nil
}

// less reports whether a < b. Both must be valid (checked by the caller).
func less(a, b debversion.Version) bool { return a.LessThan(b) }

// binNMU is the suffix of a binary-only rebuild: the source version stays
// the same (Debian Policy 5.6.12, "+bN").
var binNMU = regexp.MustCompile(`\+b[0-9]+$`)

func epochOf(v string) string {
	if e, _, ok := strings.Cut(v, ":"); ok {
		return e
	}
	return ""
}

func withoutEpoch(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		return rest
	}
	return v
}

// candidateSource derives the source version of a candidate binary version,
// using how the installed binary's version relates to its source version.
// Advisories name source versions; apt candidates are binary versions.
//
// Real cases (testdata/dpkg/source-epoch/SOURCE.md):
//   - same version (most packages): the candidate's source version is the
//     candidate without a binNMU suffix;
//   - binNMU (libcap2 1:2.66-4+deb12u3+b1 from 1:2.66-4+deb12u3): the same;
//   - an epoch of the binary package only (bsdutils 1:2.38.1-5+deb12u3 from
//     util-linux 2.38.1-5+deb12u3; the source has no epoch, and neither have
//     the tracker's fixed versions): the candidate must carry the same
//     epoch, which is dropped.
//
// Anything else (linux-signed-amd64 6.1.192+3 for 6.1.192-3) is not
// comparable: ok is false.
func candidateSource(installedBin, installedSrc, candidate string) (string, bool) {
	bin := binNMU.ReplaceAllString(installedBin, "")
	c := binNMU.ReplaceAllString(candidate, "")
	switch {
	case bin == installedSrc:
		return c, true
	case epochOf(bin) != "" && epochOf(installedSrc) == "" && withoutEpoch(bin) == installedSrc:
		if epochOf(c) != epochOf(bin) {
			return "", false
		}
		return withoutEpoch(c), true
	}
	return "", false
}
