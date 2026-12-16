// Package imageref matches containers' image references against a name,
// a reference, a tag pattern or a digest: the rules of the search
// (`provenum where nginx:1.27*`) and of the watchlist's image entries
// (`provenum watchlist add --image 'php:*'`), so both find the same
// containers.
package imageref

import (
	"regexp"
	"strings"
)

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{1,64}$`)

// Pattern is a compiled image pattern:
//   - a digest ("sha256:1111"): a prefix of the image ID or of a
//     repository digest;
//   - a name without ":" and "/" ("nginx", "php*"): the repository's last
//     path element, in lower case, so "nginx" matches
//     docker.io/library/nginx:1.27 and ghcr.io/org/nginx:2;
//   - otherwise a reference ("nginx:1.27*", "ghcr.io/org/app"): Docker
//     Hub's implicit docker.io/library/ is dropped on both sides; without
//     a tag any tag of the repository matches, an image without a tag is
//     ":latest".
//
// "*" stands for any characters and "?" for one.
type Pattern struct {
	digest string
	name   bool
	tagged bool
	m      matcher
}

// Compile compiles a pattern.
func Compile(pattern string) Pattern {
	switch {
	case digestRE.MatchString(pattern):
		return Pattern{digest: pattern}
	case !strings.ContainsAny(pattern, ":/"):
		return Pattern{name: true, m: newMatcher(strings.ToLower(pattern))}
	}
	t := Normalise(pattern)
	_, tag := Split(t)
	return Pattern{tagged: tag != "", m: newMatcher(t)}
}

// Match reports whether a container's image matches: its reference, image
// ID and repository digests ("nginx@sha256:…").
func (p Pattern) Match(image, imageID string, repoDigests []string) bool {
	if p.digest != "" {
		if strings.HasPrefix(imageID, p.digest) {
			return true
		}
		for _, d := range repoDigests {
			if _, dg, ok := strings.Cut(d, "@"); ok && strings.HasPrefix(dg, p.digest) {
				return true
			}
		}
		return false
	}
	if p.name {
		return p.m.match(RepoName(image))
	}
	ref := Normalise(image)
	repo, tag := Split(ref)
	if !p.tagged {
		return p.m.match(repo)
	}
	if tag == "" {
		return p.m.match(ref) || p.m.match(ref+":latest")
	}
	return p.m.match(ref)
}

// Normalise drops Docker Hub's implicit parts: docker.io/library/nginx is
// nginx.
func Normalise(ref string) string {
	r := strings.TrimPrefix(ref, "docker.io/")
	return strings.TrimPrefix(r, "library/")
}

// Split splits a reference into repository and tag or digest (":1.27",
// "@sha256:…"); the tag is "" when there is none.
func Split(ref string) (repo, tag string) {
	if i := strings.Index(ref, "@"); i >= 0 {
		return ref[:i], ref[i:]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i:]
	}
	return ref, ""
}

// RepoName is the last path element of a reference's repository, in lower
// case: "nginx" for docker.io/library/nginx:1.27.
func RepoName(ref string) string {
	repo, _ := Split(ref)
	if i := strings.LastIndex(repo, "/"); i >= 0 {
		repo = repo[i+1:]
	}
	return strings.ToLower(repo)
}

// ShortDigest shortens an image ID to "sha256:" and its first 12 hex
// digits.
func ShortDigest(id string) string {
	if len(id) > 19 && strings.HasPrefix(id, "sha256:") {
		return id[:19]
	}
	return id
}

// matcher matches exactly, or as a pattern with "*" and "?".
type matcher struct {
	exact string
	re    *regexp.Regexp
}

func newMatcher(term string) matcher {
	if !strings.ContainsAny(term, "*?") {
		return matcher{exact: term}
	}
	q := regexp.QuoteMeta(term)
	q = strings.ReplaceAll(q, `\*`, `.*`)
	q = strings.ReplaceAll(q, `\?`, `.`)
	return matcher{re: regexp.MustCompile("^" + q + "$")}
}

func (m matcher) match(s string) bool {
	if m.re != nil {
		return m.re.MatchString(s)
	}
	return s == m.exact
}
