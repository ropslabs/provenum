package match

import (
	"fmt"
	"slices"
	"sync"

	"github.com/ropslabs/provenum/internal/server/store"
)

// assessments share what does not depend on the host (ADR 0013): the
// tracker rows of a source package in a release, and which of them are
// open at a source version. Both are computed once per tracker generation
// and used by every host with that package or version, so a host only
// evaluates the advisories open at its versions instead of every row of
// its sources.
//
// The rows of a generation never change (feed_debian is keyed by it), so
// rows read in one match transaction stay valid for every later match of
// the same generation; a new generation drops everything.
type assessments struct {
	mu   sync.Mutex
	gen  int64
	srcs map[string]*sourceRows // release\x00source
	// read reads the rows of sources in a release: nil reads the
	// tracker's; readUbuntu brings Canonical's into their form.
	read func(v store.MatchView, release string, names []string) ([]store.DebianAdvisory, error)
}

// readUbuntu reads the ubuntu-osv rows of sources in a release (VERSION_ID)
// in the tracker's form (ubuntu.go).
func readUbuntu(v store.MatchView, release string, names []string) ([]store.DebianAdvisory, error) {
	rows, err := v.UbuntuAdvisories(release, names)
	if err != nil {
		return nil, err
	}
	return UbuntuRows(rows), nil
}

// sourceRows are the tracker rows of one source package in one release.
type sourceRows struct {
	rows  []store.DebianAdvisory // sorted by advisory
	index map[string]int         // advisory -> row
	// open: version -> rows open at that version (not fixed in it, and the
	// release not marked as never affected).
	open map[string][]int
	// debian is Debian's newest version of the source in the release, ""
	// if the rows name none (origin.go).
	debian string
}

// sources returns the tracker rows of names in release for generation gen,
// reading those not cached yet through v. A source without rows has an
// empty entry: it is cached too.
func (a *assessments) sources(v store.MatchView, gen int64, release string, names []string) (map[string]*sourceRows, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.gen != gen || a.srcs == nil {
		a.gen, a.srcs = gen, map[string]*sourceRows{}
	}
	out := make(map[string]*sourceRows, len(names))
	var missing []string
	for _, n := range names {
		if sr, ok := a.srcs[release+"\x00"+n]; ok {
			out[n] = sr
		} else {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	read := a.read
	if read == nil {
		read = func(v store.MatchView, release string, names []string) ([]store.DebianAdvisory, error) {
			return v.DebianAdvisories(release, names)
		}
	}
	rows, err := read(v, release, missing)
	if err != nil {
		return nil, err
	}
	for _, n := range missing {
		sr := &sourceRows{index: map[string]int{}, open: map[string][]int{}}
		a.srcs[release+"\x00"+n] = sr
		out[n] = sr
	}
	for _, r := range rows {
		sr := out[r.Source]
		if sr == nil || r.Release != release {
			return nil, fmt.Errorf("advisory rows: unexpected row %s %s %s", r.Release, r.Source, r.Advisory)
		}
		sr.index[r.Advisory] = len(sr.rows)
		sr.rows = append(sr.rows, r)
	}
	for _, n := range missing {
		out[n].debian = newestRepoVersion(out[n].rows)
	}
	return out, nil
}

// openAt returns the rows open at a source version, computed once per
// version. A row is open unless the release was never affected (fixed
// version 0) or the version has the fix. An invalid version or fixed
// version leaves the row open: evaluate makes the finding unconfirmed.
func (a *assessments) openAt(sr *sourceRows, version string) []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if idx, ok := sr.open[version]; ok {
		return idx
	}
	v, vok := parseVersion(version)
	idx := []int{}
	for i, r := range sr.rows {
		if r.Status == "resolved" {
			if r.FixedVersion == "0" {
				continue
			}
			if fv, ok := parseVersion(r.FixedVersion); ok && vok && !less(v, fv) {
				continue
			}
		}
		idx = append(idx, i)
	}
	sr.open[version] = idx
	return idx
}

// relevantRows picks the tracker rows a host's match needs: those open at
// one of its installed source versions (at the running kernel's version
// for the kernel), those open at a version kept for a restart (kept, by
// source), and those of its open findings, whose outcome decides whether
// they close. The other rows would only yield outcomes nothing
// uses (fixed or not affected without a finding). A source with a binary
// package whose origin cannot be told (uncertain) needs every row but the
// never affected: its fixes do not count (origin.go).
func (a *assessments) relevantRows(srcs map[string]*sourceRows, installed map[string][]store.Component,
	rk runningKernel, open map[string][]string, uncertain map[string]string, isKernel func(string) bool,
	kept map[string]string) []store.DebianAdvisory {
	names := make([]string, 0, len(srcs))
	for n := range srcs {
		names = append(names, n)
	}
	slices.Sort(names)
	var out []store.DebianAdvisory
	for _, n := range names {
		sr := srcs[n]
		pick := map[int]bool{}
		if isKernel(n) {
			// Only the running kernel's source is matched.
			if n == rk.source && rk.version.s != "" {
				for _, i := range a.openAt(sr, rk.version.s) {
					pick[i] = true
				}
			}
		} else {
			seen := map[string]bool{}
			for _, c := range installed[n] {
				if uncertain[c.Ref()] != "" {
					for i, r := range sr.rows {
						if r.FixedVersion != "0" {
							pick[i] = true
						}
					}
					continue
				}
				if !seen[c.SourceVersion] {
					seen[c.SourceVersion] = true
					for _, i := range a.openAt(sr, c.SourceVersion) {
						pick[i] = true
					}
				}
			}
			if v := kept[n]; v != "" {
				for _, i := range a.openAt(sr, v) {
					pick[i] = true
				}
			}
		}
		for _, adv := range open[n] {
			if i, ok := sr.index[adv]; ok {
				pick[i] = true
			}
		}
		idx := make([]int, 0, len(pick))
		for i := range pick {
			idx = append(idx, i)
		}
		slices.Sort(idx)
		for _, i := range idx {
			out = append(out, sr.rows[i])
		}
	}
	return out
}

// listed reports whether the tracker has a row for source and advisory.
func listed(srcs map[string]*sourceRows, source, advisory string) bool {
	sr := srcs[source]
	if sr == nil {
		return false
	}
	_, ok := sr.index[advisory]
	return ok
}
