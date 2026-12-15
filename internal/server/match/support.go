package match

import (
	"fmt"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Distribution support of a host's OS release (ARCHITECTURE §5.3): only the
// release's support counts. Upstream EOL of software the distribution
// packages (nginx 1.22 in Debian 12) never makes a host's status; the
// distribution keeps patching it while the release is supported.

// EndingWithin is how soon a support end makes a release "ending"
// (ARCHITECTURE §5.4: support ending within 90 days is P2).
const EndingWithin = 90 * 24 * time.Hour

// ELTS sources, checked on 2026-12-07 against Freexian's Release files of
// stretch, buster and bullseye (deb.freexian.com/extended-lts/dists/<codename>/Release):
// "Origin: Freexian", "Label: Freexian-Extended-LTS", "Codename: <codename>".
const (
	eltsOrigin = "Freexian"
	eltsLabel  = "Freexian-Extended-LTS"
)

// supportInput is what a host's support status depends on.
type supportInput struct {
	osID, versionID, codename, osName string
	lists                             []model.AptList // the host's apt lists; nil with listsKnown false: aptsources failed
	listsKnown                        bool
	container                         bool            // a container's base OS: its apt lists are not collected
	eolState                          store.FeedState // of the endoflife feed
	eolRows                           []store.EOLRelease
	staleAfter                        time.Duration
	now                               time.Time
}

// osSupport decides the support status of a host's OS release from fresh
// endoflife.date data. Whatever it cannot tell is unknown, with the reason,
// and never leads to os-migration (principle 8: unknown is not absent).
func osSupport(m feeds.EOLMap, in supportInput) store.OSSupport {
	rule, ok := m.OS[in.osID]
	if !ok {
		return store.OSSupport{Status: store.SupportUnknown, Reason: "no support data for " + in.osName}
	}
	prod := m.Products[rule.Product]
	sup := store.OSSupport{Status: store.SupportUnknown, Product: rule.Product, Cycle: in.versionID}
	switch {
	case in.versionID == "":
		sup.Reason = in.osName + " has no VERSION_ID (testing or unstable?): its support end is unknown"
		return sup
	case in.eolState.Gen == 0:
		sup.Reason = "no endoflife.date data yet: support end unknown"
		return sup
	case in.now.Sub(in.eolState.LastSuccess) > in.staleAfter:
		sup.Reason = "the endoflife.date data is stale (last checked " + in.eolState.LastSuccess.UTC().Format(time.DateTime) +
			" UTC): support end unknown"
		return sup
	}
	var r *store.EOLRelease
	for i := range in.eolRows {
		if in.eolRows[i].Release == in.versionID {
			r = &in.eolRows[i]
		}
	}
	name := in.osName
	if r == nil {
		sup.Reason = fmt.Sprintf("%s %s is not in the endoflife.date data: support end unknown", rule.Product, in.versionID)
		return sup
	}
	today := in.now.UTC().Format(time.DateOnly)
	end, flagged := m.SupportEnd(*r)
	sup.Ends = end
	switch {
	case end == "" && !flagged:
		sup.Status, sup.Reason = store.SupportSupported, name+": no end of "+prod.SupportName+" announced per endoflife.date"
		return sup
	case end > today:
		days := daysBetween(today, end)
		sup.Status, sup.Reason = store.SupportSupported, fmt.Sprintf("%s: %s until %s per endoflife.date", name, prod.SupportName, end)
		if time.Duration(days)*24*time.Hour <= EndingWithin {
			sup.Status, sup.Reason = store.SupportEnding, fmt.Sprintf("%s: %s ends on %s (in %d days) per endoflife.date", name, prod.SupportName, end, days)
		}
		return sup
	}
	ended := fmt.Sprintf("%s: %s ended on %s per endoflife.date", name, prod.SupportName, end)
	if end == "" {
		ended = fmt.Sprintf("%s: %s has ended per endoflife.date", name, prod.SupportName)
	}

	// A paid extended support may still run.
	if ext := m.ExtendedEnd(*r); ext != "" && ext > today {
		switch prod.ExtendedWhen {
		case feeds.ExtendedELTSSources:
			if in.container {
				sup.Reason = ended + "; whether " + prod.ExtendedName + " sources are configured in the container is not checked"
				return sup
			}
			if !in.listsKnown {
				sup.Reason = ended + "; whether " + prod.ExtendedName + " sources are configured is unknown (aptsources failed)"
				return sup
			}
			if hasELTS(in.lists, in.codename) {
				sup.Status, sup.Ends = store.SupportExtended, ext
				sup.Reason = fmt.Sprintf("%s; %s sources configured: %s until %s per endoflife.date", ended, prod.ExtendedName, prod.ExtendedName, ext)
				return sup
			}
		default: // unchecked
			sup.Reason = fmt.Sprintf("%s; %s until %s is not checked yet", ended, prod.ExtendedName, ext)
			return sup
		}
	}
	sup.Status, sup.Reason = store.SupportEnded, ended
	return sup
}

// ContainerSupport decides the support status of a container's base OS
// release (its own os-release) like a host's: from fresh endoflife.date
// data, unknown with the reason whatever it cannot tell. A paid extended
// support is not checked in containers (their apt lists are not
// collected): a release whose support ended but has one is unknown.
func ContainerSupport(m feeds.EOLMap, w store.Workload, eol store.FeedState, rows []store.EOLRelease, staleAfter time.Duration,
	now time.Time) store.OSSupport {
	return osSupport(m, supportInput{osID: w.OSID, versionID: w.OSVersionID, codename: w.OSCodename,
		osName: strings.TrimSpace(w.OSID + " " + w.OSVersionID), container: true, eolState: eol, eolRows: rows,
		staleAfter: staleAfter, now: now})
}

// hasELTS reports whether the host's apt lists include Freexian's ELTS
// archive for its release.
func hasELTS(lists []model.AptList, codename string) bool {
	for _, l := range lists {
		if l.Origin == eltsOrigin && l.Label == eltsLabel && codename != "" && strings.EqualFold(l.Codename, codename) && l.Error == "" {
			return true
		}
	}
	return false
}

func daysBetween(from, to string) int {
	a, err1 := time.Parse(time.DateOnly, from)
	b, err2 := time.Parse(time.DateOnly, to)
	if err1 != nil || err2 != nil {
		return 0
	}
	return int(b.Sub(a).Hours() / 24)
}

// supportGap is the coverage gap a support status adds, if any.
func supportGap(sup store.OSSupport, extendedName string) (store.Gap, bool) {
	switch sup.Status {
	case store.SupportExtended:
		// ADR 0009: no advisory data for ELTS.
		return store.Gap{Short: "No vulnerability data for " + extendedName, Detail: extendedName + " active, no advisory data"}, true
	case store.SupportUnknown:
		if sup.Reason != "" {
			return store.Gap{Short: "Support status unknown", Detail: "support status unknown: " + sup.Reason}, true
		}
	}
	return store.Gap{}, false
}
