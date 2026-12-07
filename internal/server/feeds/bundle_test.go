package feeds

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds/bundle"
)

// bundleFixture is a server with the kev and debian-tracker sources; kev is
// served by the fixture's feed server.
func bundleFixture(t *testing.T, offline bool) *fixture {
	t.Helper()
	return newFixture(t, func(_ *Source, o *Options) { o.Offline = offline })
}

func (f *fixture) withTracker(t *testing.T) {
	t.Helper()
	tracker := Defaults()[1]
	tracker.URL = f.ts.URL + "/tracker.json"
	svc, err := New(context.Background(), f.st, f.svc.log, []Source{f.src, tracker}, f.svc.o)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
}

func exportBundle(t *testing.T, f *fixture) ([]byte, bundle.Manifest) {
	t.Helper()
	var b bytes.Buffer
	m, err := f.svc.ExportBundle(context.Background(), &b)
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes(), m
}

func TestBundleRoundTrip(t *testing.T) {
	ctx := context.Background()
	src := bundleFixture(t, false)
	src.withTracker(t)
	src.srv.gzip = true
	if err := src.svc.Sync(ctx, []string{"kev"}, false, "test"); err != nil {
		t.Fatal(err)
	}
	exported := src.state(t)
	bundle, m := exportBundle(t, src)
	if len(m.Feeds) != 1 || m.Feeds[0].Name != "kev" || m.Feeds[0].Encoding != "gzip" || m.Feeds[0].SHA256 != exported.SHA256 ||
		!m.Feeds[0].Checked.Equal(exported.LastSuccess) || m.Feeds[0].Records != 4 {
		t.Fatalf("manifest feeds %+v", m.Feeds)
	}
	if len(m.Omitted) != 1 || m.Omitted[0].Name != "debian-tracker" || !strings.Contains(m.Omitted[0].Reason, "licence") {
		t.Fatalf("omitted %+v", m.Omitted)
	}
	if _, err := VerifyBundle(bytes.NewReader(bundle)); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// An offline server a day later.
	dst := bundleFixture(t, true)
	dst.withTracker(t)
	dst.now = src.now.Add(24 * time.Hour)
	res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(bundle), false, "user:admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Feeds) != 1 || res.Feeds[0] != (BundleFeedResult{Name: "kev", Outcome: OutcomeUpdated, Records: 4}) || len(res.Omitted) != 1 {
		t.Fatalf("result %+v", res)
	}
	st := dst.state(t)
	// Freshness starts when the exporting server checked, not at the import.
	if st.Gen != 1 || st.SHA256 != exported.SHA256 || !st.LastSuccess.Equal(exported.LastSuccess) || !st.LastChange.Equal(dst.now) ||
		!st.SourceModified.Equal(exported.SourceModified) || st.Encoding != "gzip" {
		t.Fatalf("imported state %+v", st)
	}
	if got := dst.kev(t, "CVE-2024-1086"); len(got) != 1 {
		t.Fatal("imported data not readable")
	}
	sts, err := dst.svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sts[1].Source.Name != "debian-tracker" || sts[1].State != StateNoData || !strings.HasPrefix(sts[1].Note, "not in offline bundles: ") {
		t.Fatalf("tracker status %+v", sts[1])
	}
	if left, _ := filepath.Glob(filepath.Join(dst.dir, "*.bundle")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// The importing server can pass the data on.
	again, m2 := exportBundle(t, dst)
	if len(m2.Feeds) != 1 || m2.Feeds[0].SHA256 != exported.SHA256 || !m2.Feeds[0].Checked.Equal(exported.LastSuccess) {
		t.Fatalf("re-export %+v", m2.Feeds)
	}
	// The same data again is unchanged.
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(again), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUnchanged {
		t.Fatalf("second import %+v %v", res, err)
	}
}

func TestBundleRejectsOlderAndImplausibleData(t *testing.T) {
	ctx := context.Background()
	src := bundleFixture(t, false)
	src.srv.set(catalog(10))
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	older, _ := exportBundle(t, src)
	src.srv.set(catalog(11))
	src.srv.modified = "Sat, 05 Dec 2026 18:49:17 GMT"
	src.now = src.now.Add(7 * time.Hour)
	if err := src.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	newer, _ := exportBundle(t, src)
	src.srv.set(catalog(3))
	src.srv.modified = "Sun, 06 Dec 2026 18:49:17 GMT"
	if err := src.svc.Sync(ctx, nil, true, "test"); err != nil {
		t.Fatal(err)
	}
	shrunk, _ := exportBundle(t, src)

	dst := bundleFixture(t, true)
	dst.now = src.now
	if res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(newer), false, "user:admin"); err != nil || res.Feeds[0].Outcome != OutcomeUpdated {
		t.Fatalf("newer: %+v %v", res, err)
	}
	res, err := dst.svc.ImportBundle(ctx, bytes.NewReader(older), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeFailed || !strings.Contains(res.Feeds[0].Error, "older than the current data") ||
		!strings.Contains(res.Feeds[0].Error, "provenum feeds import --force") {
		t.Fatalf("older: %+v %v", res, err)
	}
	if st := dst.state(t); st.Records != 11 || !strings.Contains(st.LastError, "offline bundle: ") {
		t.Fatalf("after the older bundle: %+v", st)
	}
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(shrunk), false, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeFailed || !strings.Contains(res.Feeds[0].Error, "only 3 records") {
		t.Fatalf("shrunk: %+v %v", res, err)
	}
	res, err = dst.svc.ImportBundle(ctx, bytes.NewReader(shrunk), true, "user:admin")
	if err != nil || res.Feeds[0].Outcome != OutcomeUpdated || res.Feeds[0].Records != 3 {
		t.Fatalf("shrunk, forced: %+v %v", res, err)
	}
	if a, _ := dst.st.ListAudit(ctx, 1); len(a) != 1 || a[0].Action != "feed.force-import" || a[0].Actor != "user:admin" {
		t.Fatalf("audit %+v", a)
	}
}

func TestBundleRefusesFeeds(t *testing.T) {
	src := bundleFixture(t, false)
	if err := src.svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	good, _ := exportBundle(t, src)
	for _, tc := range []struct {
		name string
		mod  func(*bundle.Manifest)
		err  string
	}{
		{"unknown feed", func(m *bundle.Manifest) { m.Feeds[0].Name, m.Feeds[0].File = "nope", bundle.FileName("nope") }, `unknown feed "nope"`},
		{"tracker data", func(m *bundle.Manifest) {
			m.Feeds[0].Name, m.Feeds[0].File = "debian-tracker", bundle.FileName("debian-tracker")
		}, "must not be in a bundle"},
		{"too large", func(m *bundle.Manifest) { m.Feeds[0].Size = 9 * mib }, "size limit exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Rewrite the good bundle's manifest; the check refuses it before any data is read.
			m, files, err := bundle.Read(bytes.NewReader(good), t.TempDir(), nil)
			if err != nil {
				t.Fatal(err)
			}
			bundle.Remove(files)
			tc.mod(&m)
			var b bytes.Buffer
			_ = bundle.Write(&b, m, func(f bundle.Feed) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(make([]byte, f.Size))), nil
			})
			dst := bundleFixture(t, true)
			dst.withTracker(t)
			_, err = dst.svc.ImportBundle(t.Context(), bytes.NewReader(b.Bytes()), false, "user:admin")
			if !errors.Is(err, ErrBundle) || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
			if st := dst.state(t); st.Gen != 0 {
				t.Fatalf("state changed: %+v", st)
			}
			if left, _ := filepath.Glob(filepath.Join(dst.dir, "*")); len(left) != 0 {
				t.Errorf("files left: %v", left)
			}
		})
	}
}

func TestExportNothing(t *testing.T) {
	f := bundleFixture(t, true)
	var b bytes.Buffer
	if _, err := f.svc.ExportBundle(context.Background(), &b); !errors.Is(err, ErrNothingToExport) || b.Len() != 0 {
		t.Fatalf("err %v, %d bytes written", err, b.Len())
	}
	// A kept download that no longer matches the current data is left out.
	f = bundleFixture(t, false)
	if err := f.svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "kev.data"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := f.svc.ExportBundle(context.Background(), &b)
	if !errors.Is(err, ErrNothingToExport) || len(m.Omitted) != 1 || !strings.Contains(m.Omitted[0].Reason, "does not match") {
		t.Fatalf("%+v %v", m, err)
	}
}
