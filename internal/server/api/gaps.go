package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// collectorShort says in plain words what a host lacks when a collector
// fails (docs/collect.md). Containers collectors are "containers.<runtime>".
var collectorShort = map[string]string{
	"dpkg":          "Package list could not be read",
	"dpkgfiles":     "Package files could not be read",
	"aptsources":    "Package sources could not be read",
	"osrelease":     "OS version could not be read",
	"kernel":        "Kernel version could not be read",
	"procmaps":      "Usage data incomplete",
	"privileged":    "Privileged programs not checked",
	"systemd":       "Services could not be read",
	"containerpkgs": "Container packages could not be read",
	"host":          "Host data could not be read",
}

// gapsOf lists what is not known about one host (CLAUDE.md, principle 8):
// a failed scan, no or a stale snapshot, failed or stale collectors, and
// what the match could not cover. Each gap has a short form for the
// summary and the technical detail for the host detail.
func (s *Server) gapsOf(now time.Time, run *store.ScanRun, asset *store.Asset, cov []store.Coverage, st store.MatchState) []store.Gap {
	var gaps []store.Gap
	if run != nil && run.Status == "failed" {
		gaps = append(gaps, store.Gap{Short: "Last scan failed", Detail: withError("last scan failed at "+utc(run.FinishedAt), run.Error)})
	}
	switch {
	case asset == nil:
		gaps = append(gaps, store.Gap{Short: "Not scanned yet", Detail: "no snapshot received yet"})
	case now.Sub(asset.LastSeen) > s.assetStaleAfter:
		gaps = append(gaps, store.Gap{Short: "Data out of date: last snapshot " + age(now.Sub(asset.LastSeen)) + " ago",
			Detail: "no snapshot since " + utc(asset.LastSeen) + " (stale)"})
	}
	for _, c := range cov {
		var detail string
		switch ci := s.coverageInfo(c); ci.Status {
		case "failed":
			detail = withError("collector "+c.Collector+" failed", c.Error)
		case "stale":
			since := "never succeeded"
			if !c.LastSuccess.IsZero() {
				since = "data from " + utc(c.LastSuccess)
			}
			detail = withError(fmt.Sprintf("collector %s failed %d times in a row (%s)", c.Collector, c.Failures, since), c.Error)
		default:
			continue
		}
		gaps = append(gaps, store.Gap{Short: collectorGap(c.Collector, c.Error), Detail: detail})
	}
	return append(gaps, st.Gaps...)
}

// hostGapsDetail are one host's gaps for its detail view.
func (s *Server) hostGapsDetail(r *http.Request, h store.Host, run *store.ScanRun, st store.MatchState) ([]store.Gap, error) {
	var asset *store.Asset
	a, err := s.store.AssetByHost(r.Context(), h.ID)
	switch {
	case err == nil:
		asset = &a
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	cov, err := s.store.CoverageByHost(r.Context(), h.ID)
	if err != nil {
		return nil, err
	}
	return s.gapsOf(s.now(), run, asset, cov, st), nil
}

// collectorGap: "Usage data incomplete", with ", collector needs root"
// when the collector was refused access.
func collectorGap(collector, err string) string {
	short, ok := collectorShort[collector]
	switch {
	case ok:
	case strings.HasPrefix(collector, "containers."):
		short = "Containers could not be read"
	default:
		short = "Host data incomplete (" + collector + ")"
	}
	if e := strings.ToLower(err); strings.Contains(e, "permission denied") || strings.Contains(e, "as root") {
		short += ", collector needs root"
	}
	return short
}

// shortGaps are the distinct short forms, in order, without notes: a note
// is shown on the host only.
func shortGaps(gaps []store.Gap) []string {
	var out []string
	for _, g := range gaps {
		if !g.Note && g.Short != "" && !slices.Contains(out, g.Short) {
			out = append(out, g.Short)
		}
	}
	return out
}

// age: "45 min", "27 h", "3 days".
func age(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}
