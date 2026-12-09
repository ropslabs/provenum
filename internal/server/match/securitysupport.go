package match

import (
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/feeds/securitysupport"
	"github.com/ropslabs/provenum/internal/server/store"
)

// supportRule is one line of a debian-security-support list, compiled.
type supportRule struct {
	e  store.SecuritySupport
	re *regexp.Regexp
}

// supportRules caches the compiled lists per feed generation and release:
// every host of a release uses the same list.
type supportRules struct {
	mu  sync.Mutex
	gen int64
	by  map[string][]supportRule
}

// rules returns the compiled list of a Debian release ("12"); nil when
// the feed has not been imported. A pattern Go cannot compile was dropped
// at import (securitysupport.Compile), so none fails here; one that does
// anyway is skipped, never matched loosely.
func (c *supportRules) rules(v store.MatchView, release string) ([]supportRule, error) {
	st, err := v.FeedState(feeds.SecuritySupportFeed)
	if err != nil || st.Gen == 0 {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != st.Gen || c.by == nil {
		c.gen, c.by = st.Gen, map[string][]supportRule{}
	}
	if r, ok := c.by[release]; ok {
		return r, nil
	}
	entries, err := v.SecuritySupport(release)
	if err != nil {
		return nil, err
	}
	r := make([]supportRule, 0, len(entries))
	for _, e := range entries {
		re, err := securitysupport.Compile(e.Pattern)
		if err != nil {
			continue
		}
		r = append(r, supportRule{e: e, re: re})
	}
	c.by[release] = r
	return r, nil
}

// supportLimits returns the installed source packages (sorted) whose
// security support Debian limits or ends, in their order. The first matching line
// decides, as in Debian's check-support-status; a supported line is an
// exception to a pattern. Unlike check-support-status, an ended line
// without a date counts as ended (docs/feeds.md).
func supportLimits(rules []supportRule, sources []string, now time.Time) []store.SupportLimit {
	if len(rules) == 0 {
		return nil
	}
	today := now.UTC().Format(time.DateOnly)
	var out []store.SupportLimit
	for _, src := range sources {
		for _, r := range rules {
			if !r.re.MatchString(src) {
				continue
			}
			l := store.SupportLimit{Source: src, Details: r.e.Details}
			switch r.e.Status {
			case securitysupport.StatusEnded:
				l.Status, l.Ends, l.LastVersion = store.SupportLimitEnded, r.e.Ends, r.e.LastVersion
				if l.Ends > today {
					l.Status = store.SupportLimitEnding
				}
			case securitysupport.StatusLimited:
				l.Status = store.SupportLimitLimited
			}
			if l.Status != "" {
				out = append(out, l)
			}
			break
		}
	}
	return out
}

// debianMajor returns the major version of a Debian VERSION_ID ("12"),
// which names the release's list; "" if it is not a number.
func debianMajor(versionID string) string {
	if _, err := strconv.Atoi(versionID); err != nil {
		return ""
	}
	return versionID
}
