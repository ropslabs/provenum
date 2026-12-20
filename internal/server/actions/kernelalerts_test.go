package actions

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// KernelAlerts gives the matcher the EPSS threshold (none when the class is
// off or the data stale) and the watchlist.
func TestKernelAlerts(t *testing.T) {
	ctx := t.Context()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	staleAfter := map[string]time.Duration{epssFeed: 72 * time.Hour}

	c, err := KernelAlerts(ctx, st, Policy{StaleAfter: staleAfter}, now)
	if err != nil || c.EPSSMin != DefaultEPSSMin || c.Watched != nil {
		t.Fatalf("no data, empty watchlist: %+v, %v", c, err)
	}

	gen, err := st.BeginFeedImport(ctx, epssFeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertEPSS(ctx, gen, []store.EPSSScore{{CVE: "CVE-2099-0001", EPSS: 0.7, Percentile: 0.99}}); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitFeedImport(ctx, store.FeedState{Name: epssFeed, Gen: gen, LastSuccess: now, LastChange: now, Records: 1}, nil); err != nil {
		t.Fatal(err)
	}
	audit := func(e store.WatchEntry) store.AuditEntry {
		return store.AuditEntry{At: now, Actor: "test", Action: "watchlist.add", Target: e.Value}
	}
	for _, e := range []store.WatchEntry{{Kind: store.WatchPackage, Value: "linux-gke"}, {Kind: store.WatchCVE, Value: "CVE-2099-0002"}} {
		e.AddedBy, e.AddedAt = "test", now
		if _, err := st.AddWatch(ctx, e, audit); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name string
		p    Policy
		at   time.Time
		want float64
	}{
		{"threshold", Policy{EPSSMin: 0.3, StaleAfter: staleAfter}, now, 0.3},
		{"class off", Policy{EPSSMin: 1, StaleAfter: staleAfter}, now, 0},
		{"stale", Policy{StaleAfter: staleAfter}, now.Add(73 * time.Hour), 0},
	} {
		c, err := KernelAlerts(ctx, st, tc.p, tc.at)
		if err != nil || c.EPSSMin != tc.want {
			t.Errorf("%s: EPSSMin %v, %v; want %v", tc.name, c.EPSSMin, err, tc.want)
		}
		if c.Watched == nil {
			t.Fatalf("%s: no watchlist", tc.name)
		}
		for _, w := range []struct {
			source, advisory string
			want             bool
		}{{"linux-gke", "CVE-2099-0003", true}, {"linux", "CVE-2099-0002", true}, {"linux", "CVE-2099-0003", false}} {
			f := store.Finding{Ecosystem: "Ubuntu:24.04", Source: w.source, Advisory: w.advisory}
			if got := c.Watched(f); got != w.want {
				t.Errorf("%s: watched %s %s: %v", tc.name, f.Source, f.Advisory, got)
			}
		}
	}
}
