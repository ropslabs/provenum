package feeds

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
)

// ubuntuFixtures holds real records in the tarball's layout (README.md
// there: CC BY-SA 4.0, Canonical Ltd.).
const ubuntuFixtures = "../../../testdata/feeds/ubuntu-osv"

func defaultSource(t *testing.T, name string) Source {
	t.Helper()
	for _, s := range Defaults() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no default feed %s", name)
	return Source{}
}

// ubuntuTarball returns an osv-all.tar.xz of the fixtures, built once:
// xz compression is slow under the race detector.
func ubuntuTarball(t *testing.T) []byte {
	t.Helper()
	tarballOnce.Do(func() { tarballBytes = buildUbuntuTarball(t) })
	if tarballBytes == nil {
		t.Fatal("no tarball")
	}
	return tarballBytes
}

var (
	tarballOnce  sync.Once
	tarballBytes []byte
)

func buildUbuntuTarball(t *testing.T) []byte {
	t.Helper()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	err := filepath.WalkDir(ubuntuFixtures, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(ubuntuFixtures, p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	})
	if err == nil {
		err = tw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	var xb bytes.Buffer
	xw, err := xz.NewWriter(&xb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xw.Write(tb.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}
	return xb.Bytes()
}

func newUbuntuFixture(t *testing.T, mod func(*Source)) *fixture {
	t.Helper()
	f := newFixture(t, func(s *Source, _ *Options) {
		url := s.URL
		*s = defaultSource(t, UbuntuFeed)
		s.URL = url
		if mod != nil {
			mod(s)
		}
	})
	f.srv.set(ubuntuTarball(t))
	return f
}

func (f *fixture) ubuntu(t *testing.T) (st Status) {
	t.Helper()
	sts, err := f.svc.Status(context.Background())
	if err != nil || len(sts) != 1 {
		t.Fatalf("status %v %v", sts, err)
	}
	return sts[0]
}

// The tarball is decompressed from xz, imported for the default releases
// and imported again only when it changed (ETag).
func TestUbuntuSync(t *testing.T) {
	f := newUbuntuFixture(t, nil)
	ctx := context.Background()
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	st := f.ubuntu(t)
	if st.Gen != 1 || st.Records != 12 || st.Dropped != 0 || !reflect.DeepEqual(st.Releases, UbuntuReleases) ||
		!reflect.DeepEqual(st.Selected, UbuntuReleases) || st.ETag == "" {
		t.Fatalf("state %+v", st.FeedState)
	}
	want := map[string]int64{"20.04": 3, "22.04": 3, "24.04": 4, "26.04": 2}
	for r, n := range want {
		if got := st.ReleaseState[r].Records; got != n {
			t.Errorf("%s: %d records, want %d", r, got, n)
		}
	}
	if !strings.Contains(st.Source.Attribution, "Canonical") || !strings.Contains(st.Source.Attribution, "CC BY-SA 4.0") {
		t.Errorf("attribution %q", st.Source.Attribution)
	}

	// Unchanged at the source: a conditional request, no import.
	f.now = f.now.Add(7 * time.Hour)
	if err := f.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if got := f.srv.last().Header.Get("If-None-Match"); got != st.ETag {
		t.Errorf("If-None-Match %q, want %q", got, st.ETag)
	}
	if st2 := f.ubuntu(t); st2.Gen != 1 || !st2.LastSuccess.Equal(f.now) {
		t.Errorf("after an unchanged check: %+v", st2.FeedState)
	}
}

func TestUbuntuSyncSelectedRelease(t *testing.T) {
	f := newUbuntuFixture(t, func(s *Source) { s.Releases = []string{"24.04"} })
	if err := f.svc.Sync(context.Background(), nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	if st := f.ubuntu(t); st.Records != 4 || !reflect.DeepEqual(st.Releases, []string{"24.04"}) {
		t.Fatalf("state %+v", st.FeedState)
	}
}

// Broken or oversized data is rejected; the last good data stays.
func TestUbuntuSyncRejects(t *testing.T) {
	good := newUbuntuFixture(t, nil)
	tarball := ubuntuTarball(t)
	for _, tc := range []struct {
		name string
		body []byte
		mod  func(*Source)
		want string
	}{
		{"truncated xz", tarball[:len(tarball)-20], nil, "unexpected EOF"},
		{"not xz", []byte("plain text, not a tarball"), nil, "decompress xz"},
		{"over the size limit", tarball, func(s *Source) { s.MaxSize = 4096 }, "size limit exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUbuntuFixture(t, tc.mod)
			f.srv.set(tc.body)
			err := f.svc.Sync(context.Background(), nil, false, "test")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if tc.name == "over the size limit" && !errors.Is(err, ErrTooLarge) {
				t.Errorf("not ErrTooLarge: %v", err)
			}
			if st := f.ubuntu(t); st.Gen != 0 {
				t.Errorf("imported: %+v", st.FeedState)
			}
		})
	}
	// A later broken download leaves the current data in place.
	ctx := context.Background()
	if err := good.svc.Sync(ctx, nil, false, "test"); err != nil {
		t.Fatal(err)
	}
	good.srv.set(tarball[:len(tarball)/2])
	good.now = good.now.Add(7 * time.Hour)
	if err := good.svc.Sync(ctx, nil, false, "test"); err == nil {
		t.Fatal("half a tarball accepted")
	}
	if st := good.ubuntu(t); st.Gen != 1 || st.Records != 12 {
		t.Fatalf("current data replaced: %+v", st.FeedState)
	}
	if got := good.srv.last().Method; got != http.MethodGet {
		t.Errorf("method %s", got)
	}
}

func TestUbuntuSourceLimits(t *testing.T) {
	src := defaultSource(t, UbuntuFeed)
	if src.MaxSize != 32<<30 || !src.XZ || src.Gzipped || !src.HasReleases || src.NotInBundle != "" {
		t.Errorf("source %+v", src)
	}
	bad := src
	bad.Gzipped = true
	if err := bad.validate(); err == nil {
		t.Error("gzip and xz accepted together")
	}
}
