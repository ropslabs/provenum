package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type entry struct {
	name string
	typ  byte
	data []byte
}

func build(m any, entries ...entry) ([]byte, error) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	all := entries
	if m != nil {
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		all = append([]entry{{name: ManifestName, data: raw}}, entries...)
	}
	for _, e := range all {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Typeflag: typ, Name: e.name, Size: int64(len(e.data)), Mode: 0o644}
		switch typ {
		case tar.TypeReg:
		case tar.TypeSymlink, tar.TypeLink:
			hdr.Size, hdr.Linkname = 0, "/etc/passwd"
		case tar.TypeChar, tar.TypeBlock:
			hdr.Size, hdr.Devmajor, hdr.Devminor = 0, 1, 3
		default:
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func mustBuild(t testing.TB, m any, entries ...entry) []byte {
	t.Helper()
	b, err := build(m, entries...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var created = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

func sample() (Manifest, []byte) {
	data := []byte(`{"count":0,"vulnerabilities":[]}`)
	sum := sha256.Sum256(data)
	return Manifest{Format: Format, Version: Version, Created: created, Provenum: "v0.1.0",
		Feeds:   []Feed{{Name: "kev", File: FileName("kev"), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Checked: created, Records: 0}},
		Omitted: []Omitted{{Name: "debian-tracker", Reason: "licence not clarified"}}}, data
}

func TestWriteRead(t *testing.T) {
	m, data := sample()
	var b bytes.Buffer
	if err := Write(&b, m, func(Feed) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	got, files, err := Read(bytes.NewReader(b.Bytes()), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Created != created || len(got.Feeds) != 1 || got.Omitted[0].Name != "debian-tracker" || len(files) != 1 {
		t.Fatalf("%+v %+v", got, files)
	}
	if b, err := os.ReadFile(files[0].Path); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("data %q %v", b, err)
	}
	Remove(files)
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("files left: %v", left)
	}
	// Verify only: nothing written.
	if _, files, err := Read(bytes.NewReader(b.Bytes()), "", nil); err != nil || files[0].Path != "" {
		t.Fatalf("verify: %+v %v", files, err)
	}
}

func TestReadRejects(t *testing.T) {
	m, data := sample()
	good := mustBuild(t, m, entry{name: "feeds/kev.data", data: data})
	kev := entry{name: "feeds/kev.data", data: data}
	with := func(mod func(*Manifest)) Manifest {
		c := m
		c.Feeds = append([]Feed(nil), m.Feeds...)
		mod(&c)
		return c
	}
	tampered := bytes.Clone(data)
	tampered[5] ^= 1
	for _, tc := range []struct {
		name   string
		bundle []byte
		check  func(Feed) error
		err    string
	}{
		{"not a tar file", []byte("hello"), nil, "invalid bundle"},
		{"empty", mustBuild(t, nil), nil, "invalid bundle: EOF"},
		{"manifest not first", mustBuild(t, nil, kev), nil, "the first entry must be manifest.json"},
		{"truncated in the data", good[:bytes.Index(good, data)+5], nil, "unexpected EOF"},
		{"tampered data", mustBuild(t, m, entry{name: "feeds/kev.data", data: tampered}), nil, "SHA-256 does not match the manifest"},
		{"missing data", mustBuild(t, m), nil, "in the manifest but not in the bundle"},
		{"extra entry", mustBuild(t, m, kev, entry{name: "feeds/epss.data", data: []byte("x")}), nil, "not in the manifest"},
		{"path traversal", mustBuild(t, m, kev, entry{name: "../../etc/cron.d/x", data: []byte("x")}), nil, "not in the manifest"},
		{"path traversal to the data", mustBuild(t, m, entry{name: "../feeds/kev.data", data: data}), nil, "not in the manifest"},
		{"dot path", mustBuild(t, m, entry{name: "./feeds/kev.data", data: data}), nil, "not in the manifest"},
		{"inner dot-dot", mustBuild(t, m, entry{name: "feeds/../feeds/kev.data", data: data}), nil, "not in the manifest"},
		{"absolute path", mustBuild(t, m, entry{name: "/tmp/feeds/kev.data", data: data}), nil, "not in the manifest"},
		{"symlink", mustBuild(t, m, entry{name: "feeds/kev.data", typ: tar.TypeSymlink}), nil, "not a regular file"},
		{"hard link", mustBuild(t, m, entry{name: "feeds/kev.data", typ: tar.TypeLink}), nil, "not a regular file"},
		{"character device", mustBuild(t, m, entry{name: "feeds/kev.data", typ: tar.TypeChar}), nil, "not a regular file"},
		{"block device", mustBuild(t, m, entry{name: "feeds/kev.data", typ: tar.TypeBlock}), nil, "not a regular file"},
		{"fifo", mustBuild(t, m, entry{name: "feeds/kev.data", typ: tar.TypeFifo}), nil, "not a regular file"},
		{"directory", mustBuild(t, m, entry{name: "feeds/", typ: tar.TypeDir}, kev), nil, "not a regular file"},
		{"manifest as a symlink", mustBuild(t, nil, entry{name: ManifestName, typ: tar.TypeSymlink}, kev), nil, "the first entry must be manifest.json"},
		{"manifest path in the manifest", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].File = "/etc/cron.d/x" }), entry{name: "/etc/cron.d/x", data: data}), nil, `want "feeds/kev.data"`},
		{"twice", mustBuild(t, m, kev, kev), nil, "appears twice"},
		{"manifest twice", func() []byte {
			raw, _ := json.Marshal(m)
			return mustBuild(t, m, kev, entry{name: ManifestName, data: raw})
		}(), nil, "not in the manifest"},
		{"wrong size", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].Size++ }), kev), nil, "the manifest says"},
		{"unknown version", mustBuild(t, with(func(c *Manifest) { c.Version = 2 }), kev), nil, "this server reads provenum-feeds-bundle version 1"},
		{"unknown field", mustBuild(t, map[string]any{"format": Format, "version": 1, "extra": true}), nil, "unknown field"},
		{"two JSON values", func() []byte {
			raw, _ := json.Marshal(m)
			return mustBuild(t, nil, entry{name: ManifestName, data: append(raw, raw...)}, kev)
		}(), nil, "data after the JSON object"},
		{"file name", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].File = "kev.data" }), entry{name: "kev.data", data: data}), nil, `want "feeds/kev.data"`},
		{"bad name", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].Name, c.Feeds[0].File = "../x", "feeds/../x.data" })), nil, "feed name"},
		{"bad sha", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].SHA256 = "abc" }), kev), nil, "invalid SHA-256"},
		{"bad encoding", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].Encoding = "br" }), kev), nil, "unsupported encoding"},
		{"control character in ETag", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].ETag = "a\nb" }), kev), nil, "invalid ETag"},
		{"no check time", mustBuild(t, with(func(c *Manifest) { c.Feeds[0].Checked = time.Time{} }), kev), nil, "no check time"},
		{"listed twice", mustBuild(t, with(func(c *Manifest) { c.Feeds = append(c.Feeds, c.Feeds[0]) }), kev), nil, "listed twice"},
		{"refused by check", good, func(Feed) error { return errors.New("not wanted") }, "manifest: kev: not wanted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Nothing may appear next to the import directory either.
			parent := t.TempDir()
			dir := filepath.Join(parent, "import")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			_, files, err := Read(bytes.NewReader(tc.bundle), dir, tc.check)
			if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
			if files != nil {
				t.Errorf("files returned with an error: %+v", files)
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("files left: %v", left)
			}
			if around, _ := os.ReadDir(parent); len(around) != 1 {
				t.Errorf("files written outside the import directory: %v", around)
			}
		})
	}
}

func FuzzRead(f *testing.F) {
	m, data := sample()
	for _, entries := range [][]entry{{{name: "feeds/kev.data", data: data}}, {}} {
		b, err := build(m, entries...)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	// One directory per fuzzing process (runs in a process are sequential):
	// a new one per run makes minimising very slow.
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, in []byte) {
		got, files, err := Read(bytes.NewReader(in), dir, func(f Feed) error {
			if f.Size > 1<<16 {
				return errors.New("too large")
			}
			return nil
		})
		left, _ := os.ReadDir(dir)
		if err != nil {
			if files != nil || len(left) != 0 {
				t.Fatalf("an error left data: %+v %v", files, left)
			}
			return
		}
		Remove(files)
		if len(files) != len(got.Feeds) || len(left) != len(files) {
			t.Fatalf("%d feeds, %d files, %d left", len(got.Feeds), len(files), len(left))
		}
	})
}
