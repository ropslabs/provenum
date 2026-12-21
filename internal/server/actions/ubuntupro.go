package actions

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Fixes only Ubuntu Pro has in Ubuntu containers (ROADMAP M3b PR 7b,
// decided 2026-12-21, ADR 0015): one image-rebuild action of variant
// ubuntu-pro per image. Such a fix is in no public image, so pulling does
// not help; an image built with Ubuntu Pro attached gets it, and so may an
// image on a newer base release. The action names every newer LTS release
// of Canonical's data with standard security maintenance (endoflife.date)
// and how many of its fixes that release's standard archive has: "N of M",
// those it has without a fix (none yet, or only in Ubuntu Pro there) and
// those Canonical's data does not list for it under the same source
// package, which are unknown (absent is not "not affected", decided
// 2026-12-20).

// UbuntuReleases is what "move to a newer base release" needs.
type UbuntuReleases struct {
	// Supported are the releases of Canonical's data with standard
	// security maintenance at the time, oldest first.
	Supported []SupportedRelease
	// Unknown says why the releases with standard support are not known
	// (no or stale endoflife.date data); Supported is then empty.
	Unknown string
	// fixes: the standard archive's state per release\x00source\x00advisory;
	// missing: Canonical's data does not list it (unknown).
	fixes map[string]releaseFix
}

// SupportedRelease is an Ubuntu release with standard security
// maintenance, and when that ends ("" when no end is announced).
type SupportedRelease struct {
	Release string // VERSION_ID: 24.04
	Until   string // YYYY-MM-DD
}

// releaseFix is what a release's standard archive has for an advisory of
// a source package.
type releaseFix uint8

const (
	releaseUnlisted releaseFix = iota // no row: unknown
	releaseNoFix                      // a row without a fix in the standard archive (none yet, or only in Ubuntu Pro)
	releaseFixed                      // the standard archive has a fix
)

// NewUbuntuReleases decides which releases of Canonical's data (releases,
// ubuntu-osv's) have standard security maintenance at now, from fresh
// endoflife.date data (rows of product ubuntu, its feed state and
// staleness limit), and keeps what the standard archives have of the
// advisories rows are of.
func NewUbuntuReleases(m feeds.EOLMap, eol []store.EOLRelease, eolState store.FeedState, staleAfter time.Duration,
	releases []string, rows []store.UbuntuAdvisory, now time.Time) UbuntuReleases {
	u := UbuntuReleases{fixes: map[string]releaseFix{}}
	for _, r := range rows {
		k := r.Release + "\x00" + r.Source + "\x00" + r.Advisory
		switch {
		case !r.Pro && r.FixedVersion != "":
			u.fixes[k] = releaseFixed
		case u.fixes[k] == releaseUnlisted:
			u.fixes[k] = releaseNoFix
		}
	}
	switch {
	case eolState.Gen == 0:
		u.Unknown = "no endoflife.date data yet: which releases have standard support is unknown"
		return u
	case staleAfter > 0 && now.Sub(eolState.LastSuccess) > staleAfter:
		u.Unknown = "the endoflife.date data is stale (last checked " + eolState.LastSuccess.UTC().Format(time.DateTime) +
			" UTC): which releases have standard support is unknown"
		return u
	}
	today := now.UTC().Format(time.DateOnly)
	for _, rel := range releases {
		i := slices.IndexFunc(eol, func(r store.EOLRelease) bool { return r.Release == rel })
		if i < 0 {
			continue
		}
		end, flagged := m.SupportEnd(eol[i])
		if (end == "" && !flagged) || end > today {
			u.Supported = append(u.Supported, SupportedRelease{Release: rel, Until: end})
		}
	}
	slices.SortFunc(u.Supported, func(a, b SupportedRelease) int { return strings.Compare(a.Release, b.Release) })
	return u
}

// fix is what release's standard archive has for one of an image's
// advisories, fixed only in Ubuntu Pro in its containers under the
// sources: fixed when it fixes it under every source, without a fix when
// it lists one without, otherwise unknown.
func (u UbuntuReleases) fix(release, advisory string, sources []string) releaseFix {
	out := releaseFixed
	for _, src := range sources {
		switch u.fixes[release+"\x00"+src+"\x00"+advisory] {
		case releaseNoFix:
			return releaseNoFix
		case releaseUnlisted:
			out = releaseUnlisted
		}
	}
	return out
}

// newerReleases says, for each newer release with standard support than
// base (the newest base release of the image's containers), how many of
// the advisories (with their source packages) its standard archive fixes.
// helps reports whether one fixes any.
func (u *UbuntuReleases) newerReleases(base string, advs map[string][]string) (lines []string, helps bool) {
	if u == nil {
		return []string{"which newer base releases have these fixes is not known"}, false
	}
	if u.Unknown != "" {
		return []string{"newer base releases not named: " + u.Unknown}, false
	}
	ids := slices.Sorted(func(yield func(string) bool) {
		for id := range advs {
			if !yield(id) {
				return
			}
		}
	})
	for _, r := range u.Supported {
		if r.Release <= base {
			continue
		}
		var n [releaseFixed + 1]int
		for _, id := range ids {
			n[u.fix(r.Release, id, advs[id])]++
		}
		helps = helps || n[releaseFixed] > 0
		until := "standard security maintenance, no end announced per endoflife.date"
		if r.Until != "" {
			until = "standard security maintenance until " + r.Until + " per endoflife.date"
		}
		line := fmt.Sprintf("or move to the base release Ubuntu %s (%s): %d of %d fixed in its standard archive",
			r.Release, until, n[releaseFixed], len(ids))
		if k := n[releaseNoFix]; k > 0 {
			line += fmt.Sprintf(", %d without a fix there (none yet, or only in Ubuntu Pro)", k)
		}
		if k := n[releaseUnlisted]; k > 0 {
			line += fmt.Sprintf(", %d unknown (Canonical's data does not list %s for %s under the same source package)",
				k, pronoun(k), r.Release)
		}
		lines = append(lines, line)
	}
	if lines == nil {
		lines = []string{"no newer Ubuntu LTS release than " + base + " with standard security maintenance per endoflife.date"}
	}
	return lines, helps
}

func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// eolMap is the endoflife.date mapping, parsed once.
var eolMap = sync.OnceValues(feeds.LoadEOLMap)

// imageInput reads what the image actions need besides the parts: the
// targets of the open image-refresh actions (the hint "pulling brought no
// fix") and, when a running container has a fix only Ubuntu Pro has, the
// Ubuntu releases with standard support and their standard archives' data
// of those advisories.
func (s *Service) imageInput(ctx context.Context, in *Input) error {
	acts, err := s.st.OpenActionsOfKind(ctx, store.ActionImageRefresh)
	if err != nil {
		return fmt.Errorf("image actions: %w", err)
	}
	in.Previous = PreviousTargets(acts)
	in.Ubuntu = nil
	advs := proAdvisories(*in, s.parts)
	if len(advs) == 0 {
		return nil
	}
	m, err := eolMap()
	if err != nil {
		return fmt.Errorf("endoflife.date mapping: %w", err)
	}
	rows, err := s.st.UbuntuAdvisoriesOf(ctx, advs)
	if err != nil {
		return err
	}
	product := m.OS["ubuntu"].Product
	eol, err := s.st.EOLReleases(ctx, product)
	if err != nil {
		return fmt.Errorf("%s releases: %w", product, err)
	}
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return fmt.Errorf("feed states: %w", err)
	}
	u := NewUbuntuReleases(m, eol, states[feeds.EOLFeed], s.o.Policy.StaleAfter[feeds.EOLFeed], states[feeds.UbuntuFeed].Releases,
		rows, in.Now)
	in.Ubuntu = &u
	return nil
}

// proAdvisories are the advisories only Ubuntu Pro fixes in the running
// containers of active hosts, sorted.
func proAdvisories(in Input, parts map[store.Group]*part) []string {
	seen := map[string]bool{}
	for _, p := range parts {
		for scope, c := range p.containerPro {
			if _, ok := running(in, scope, c.hostID); !ok {
				continue
			}
			for _, adv := range c.fixed {
				seen[adv] = true
			}
		}
	}
	return slices.Sorted(func(yield func(string) bool) {
		for adv := range seen {
			if !yield(adv) {
				return
			}
		}
	})
}
