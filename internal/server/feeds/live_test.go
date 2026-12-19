//go:build livefeeds

package feeds

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// liveMinimum is far below what each source had when its parser was
// written (docs/feeds.md); less means the source changed shape.
var liveMinimum = map[string]int64{
	"kev":                     1_000,     // 1,815 on 2026-12-08
	"debian-tracker":          50_000,    // 151,175 rows for bookworm and trixie on 2026-12-07
	EOLFeed:                   5_000,     // 9,506 release cycles on 2026-12-07
	"epss":                    200_000,   // 420,485 on 2026-12-07
	"debian-security-support": 100,       // 162 on 2026-12-08
	UbuntuFeed:                1_000_000, // 2,842,123 rows for 20.04 to 26.04 on 2026-12-18
}

// TestLiveFeeds syncs every default feed from its real source, with the
// same limits and checks as a server, into a throwaway database (ROADMAP
// M3a: a scheduled job checks every parser against the live feeds; nothing
// is stored). Run by make live-feeds and the "Live feeds" workflow; not
// part of make test.
func TestLiveFeeds(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	st, err := store.OpenSQLite(ctx, filepath.Join(dir, "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := New(ctx, st, log, Defaults(), Options{Dir: filepath.Join(dir, "feeds"), Version: "live-check"})
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range Defaults() {
		if _, ok := liveMinimum[src.Name]; !ok {
			t.Errorf("%s: no minimum in liveMinimum", src.Name)
		}
		if err := svc.Sync(ctx, []string{src.Name}, true, "live-check"); err != nil {
			t.Errorf("%s: %v", src.Name, err)
		}
	}
	sts, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sts {
		t.Logf("%s: %s, %d records, %d dropped, releases %v, data %s %s", s.Source.Name, s.State, s.Records, s.Dropped,
			s.Releases, s.DataVersion, s.DataDate)
		if s.State != StateOK || s.Failing() {
			t.Errorf("%s: state %s, last error %q", s.Source.Name, s.State, s.LastError)
		}
		if s.Records < liveMinimum[s.Source.Name] {
			t.Errorf("%s: %d records, expected at least %d", s.Source.Name, s.Records, liveMinimum[s.Source.Name])
		}
		// A few invalid records are normal; many mean the format changed.
		if s.Dropped*100 > s.Records {
			t.Errorf("%s: %d of %d records dropped", s.Source.Name, s.Dropped, s.Records+s.Dropped)
		}
	}
}
