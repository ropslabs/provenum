package collect

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// pingCaps is security.capability of /usr/bin/ping (iputils-ping) on
// Ubuntu 24.04, read with getxattr: revision 2, effective, cap_net_raw;
// getcap prints "cap_net_raw=ep".
const pingCaps = "0100000200200000000000000000000000000000"

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// privRoot is a merged-/usr host: dpkg registers /bin/mount, which is
// /usr/bin/mount on disk. Modes are those of Debian 12.
func privRoot() fstest.MapFS {
	exe := func(m fs.FileMode) *fstest.MapFile { return &fstest.MapFile{Data: []byte("\x7fELF"), Mode: m} }
	return fstest.MapFS{
		"bin":                                 {Data: []byte("usr/bin"), Mode: fs.ModeSymlink},
		"var/lib/dpkg/info/passwd.list":       {Data: []byte("/usr/bin/passwd\n/usr/bin/chage\n/usr/share/doc/passwd/copyright\n")},
		"var/lib/dpkg/info/sudo.list":         {Data: []byte("/usr/bin\n/usr/bin/sudo\n/usr/bin/sudoedit\n")},
		"var/lib/dpkg/info/mount.list":        {Data: []byte("/bin/mount\n")},
		"var/lib/dpkg/info/bash.list":         {Data: []byte("/usr/bin/bash\n")},
		"var/lib/dpkg/info/fuse3.list":        {Data: []byte("/usr/bin/fusermount3\n")}, // removed by the admin
		"var/lib/dpkg/info/iputils-ping.list": {Data: []byte("/usr/bin/ping\n")},
		"var/lib/dpkg/info/mtr.list":          {Data: []byte("/usr/bin/mtr-packet\n")},  // capabilities unreadable
		"var/lib/dpkg/info/gnome.list":        {Data: []byte("/usr/bin/gnome-shell\n")}, // emptied capabilities
		// A setuid file in a skipped tree is not looked at.
		"var/lib/dpkg/info/odd.list":     {Data: []byte("/usr/share/odd/helper\n")},
		"usr/bin":                        {Mode: fs.ModeDir | 0o755},
		"usr/bin/passwd":                 exe(fs.ModeSetuid | 0o755),
		"usr/bin/chage":                  exe(fs.ModeSetgid | 0o755),
		"usr/bin/sudo":                   exe(fs.ModeSetuid | 0o755),
		"usr/bin/sudoedit":               {Data: []byte("sudo"), Mode: fs.ModeSymlink}, // never followed
		"usr/bin/mount":                  exe(fs.ModeSetuid | 0o755),
		"usr/bin/bash":                   exe(0o755),
		"usr/bin/ping":                   exe(0o755),
		"usr/bin/mtr-packet":             exe(0o755),
		"usr/bin/gnome-shell":            exe(0o755),
		"usr/share/odd/helper":           exe(fs.ModeSetuid | 0o755),
		"usr/share/doc/passwd/copyright": {Data: []byte("text"), Mode: 0o644},
	}
}

// fakeCaps serves security.capability per fs.FS name: []byte, or an error.
func fakeCaps(m map[string]any) ReadCaps {
	return func(name string) ([]byte, error) {
		switch v := m[name].(type) {
		case []byte:
			return v, nil
		case error:
			return nil, v
		}
		return nil, nil
	}
}

func privRun(t *testing.T, root fs.FS) *Run {
	t.Helper()
	pkgs := []model.Package{}
	for _, n := range []string{"passwd", "sudo", "mount", "bash", "fuse3", "odd", "iputils-ping", "mtr", "gnome"} {
		pkgs = append(pkgs, model.Package{Name: n, Arch: "amd64", Status: "installed"})
	}
	ix, err := BuildFileIndex(root, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: ix}}}
}

func TestPrivileged(t *testing.T) {
	root := privRoot()
	caps := fakeCaps(map[string]any{
		"usr/bin/ping":         mustHex(t, pingCaps),
		"usr/bin/mtr-packet":   &fs.PathError{Op: "lgetxattr", Path: "usr/bin/mtr-packet", Err: syscall.EACCES},
		"usr/bin/gnome-shell":  mustHex(t, "0000000200000000000000000000000000000000"), // revision 2, no bits
		"usr/share/odd/helper": mustHex(t, pingCaps),                                   // skipped tree
	})
	res, err := PrivilegedCollector{Root: root, Caps: caps}.Collect(context.Background(), privRun(t, root))
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	want := []model.PrivilegedFile{
		{Path: "/usr/bin/chage", Package: "passwd:amd64", Mode: "2755"},
		{Path: "/usr/bin/mount", Package: "mount:amd64", Mode: "4755"},
		{Path: "/usr/bin/mtr-packet", Package: "mtr:amd64", Mode: "0755",
			CapabilitiesUnknown: "lgetxattr usr/bin/mtr-packet: permission denied"},
		{Path: "/usr/bin/passwd", Package: "passwd:amd64", Mode: "4755"},
		{Path: "/usr/bin/ping", Package: "iputils-ping:amd64", Mode: "0755",
			Capabilities: &model.FileCapabilities{Permitted: []string{"cap_net_raw"}, Effective: true}},
		{Path: "/usr/bin/sudo", Package: "sudo:amd64", Mode: "4755"},
	}
	if !reflect.DeepEqual(s.PrivilegedFiles, want) {
		t.Errorf("got  %+v\nwant %+v", s.PrivilegedFiles, want)
	}
}

func TestPrivilegedNoneFound(t *testing.T) {
	root := fstest.MapFS{
		"var/lib/dpkg/info/bash.list": {Data: []byte("/usr/bin/bash\n")},
		"usr/bin/bash":                {Data: []byte("\x7fELF"), Mode: 0o755},
	}
	res, err := PrivilegedCollector{Root: root, Caps: fakeCaps(nil)}.Collect(context.Background(), privRun(t, root))
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	if s.PrivilegedFiles == nil || len(s.PrivilegedFiles) != 0 {
		t.Errorf("success without privileged files must be an empty list, not omitted: %#v", s.PrivilegedFiles)
	}
}

func TestPrivilegedWithoutIndexFails(t *testing.T) {
	_, err := PrivilegedCollector{Root: privRoot(), Caps: fakeCaps(nil)}.Collect(context.Background(), &Run{})
	if err == nil || !strings.Contains(err.Error(), "dpkgfiles") {
		t.Fatalf("without the file index the collector must fail: %v", err)
	}
}

// lstatDeniedFS fails lstat of one path, as an unreadable directory would.
type lstatDeniedFS struct{ fstest.MapFS }

func (d lstatDeniedFS) Lstat(name string) (fs.FileInfo, error) {
	if name == "usr/bin/sudo" {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrPermission}
	}
	return d.MapFS.Lstat(name)
}

func (d lstatDeniedFS) ReadLink(name string) (string, error) { return d.MapFS.ReadLink(name) }

func TestPrivilegedUncheckedFileFails(t *testing.T) {
	root := lstatDeniedFS{privRoot()}
	_, err := PrivilegedCollector{Root: root, Caps: fakeCaps(nil)}.Collect(context.Background(), privRun(t, privRoot()))
	if err == nil || !strings.Contains(err.Error(), "could not check 1 package files, e.g. /usr/bin/sudo") {
		t.Fatalf("an unchecked file may be setuid: the collector must fail: %v", err)
	}
}

func TestPrivilegedTooMany(t *testing.T) {
	root := fstest.MapFS{}
	var list strings.Builder
	for i := range maxPrivilegedFiles + 1 {
		p := "usr/bin/s" + strconv.Itoa(i)
		list.WriteString("/" + p + "\n")
		root[p] = &fstest.MapFile{Mode: fs.ModeSetuid | 0o755}
	}
	root["var/lib/dpkg/info/many.list"] = &fstest.MapFile{Data: []byte(list.String())}
	_, err := PrivilegedCollector{Root: root, Caps: fakeCaps(nil)}.Collect(context.Background(), privRun(t, root))
	if err == nil || !strings.Contains(err.Error(), "more than 1000") {
		t.Fatalf("err %v", err)
	}
}

func TestParseCaps(t *testing.T) {
	tests := []struct {
		name, hex string
		want      *model.FileCapabilities
		err       string
	}{
		{"ping, revision 2", pingCaps, &model.FileCapabilities{Permitted: []string{"cap_net_raw"}, Effective: true}, ""},
		// revision 1: one 32-bit pair; cap_net_bind_service (10) permitted, not effective
		{"revision 1", "00000001" + "00040000" + "00000000", &model.FileCapabilities{Permitted: []string{"cap_net_bind_service"}}, ""},
		// revision 3 (namespaced): cap_setuid (7) and cap_bpf (39) permitted, cap_kill (5) inheritable, rootid 1000
		{"revision 3, high bits", "01000003" + "80000000" + "20000000" + "80000000" + "00000000" + "e8030000",
			&model.FileCapabilities{Permitted: []string{"cap_setuid", "cap_bpf"}, Inheritable: []string{"cap_kill"}, Effective: true}, ""},
		{"unknown bit", "01000002" + "00000000" + "00000000" + "00080000" + "00000000",
			&model.FileCapabilities{Permitted: []string{"cap_43"}, Effective: true}, ""},
		{"short", "010000", nil, "too short"},
		{"wrong size", "01000002" + "00200000", nil, "has 8 bytes, want 20"},
		{"unknown revision", "01000004" + "00200000" + "00000000" + "00000000" + "00000000", nil, "revision 0x4 is not known"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCaps(mustHex(t, tc.hex))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestParseCapsRevision3Bits(t *testing.T) {
	// cap_bpf is bit 39: bit 7 of the second permitted word.
	got, err := parseCaps(mustHex(t, "01000003"+"00000000"+"00000000"+"80000000"+"00000000"+"00000000"))
	if err != nil || !reflect.DeepEqual(got.Permitted, []string{"cap_bpf"}) {
		t.Errorf("%+v %v", got, err)
	}
}

// TestHostCaps reads real attributes: none on a fresh file, and when the
// build host's ping carries capabilities, those through the root but not
// through a symlink to it.
func TestHostCaps(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "usr/bin/plain"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(dir, "bin")); err != nil {
		t.Fatal(err)
	}
	root, closer, err := rootfs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	read := HostCaps(dir, root)
	for _, name := range []string{"usr/bin/plain", "bin/plain"} {
		if b, err := read(name); err != nil || b != nil {
			t.Errorf("%s: %x %v, want none", name, b, err)
		}
	}
	if _, err := read("usr/bin/missing"); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("missing file: %v", err)
	}

	buf := make([]byte, 64)
	if n, err := syscall.Getxattr("/usr/bin/ping", "security.capability", buf); err != nil || n == 0 {
		t.Skip("/usr/bin/ping has no file capabilities on this host")
	}
	host, hostCloser, err := rootfs.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hostCloser.Close() }()
	b, err := HostCaps("/", host)("usr/bin/ping")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := parseCaps(b); err != nil || !slices.Contains(c.Permitted, "cap_net_raw") {
		t.Errorf("ping: %+v %v", c, err)
	}
	if err := os.Symlink("/usr/bin/ping", filepath.Join(dir, "usr/bin/ping")); err != nil {
		t.Fatal(err)
	}
	if b, err := read("usr/bin/ping"); err != nil || b != nil {
		t.Errorf("a symlink must not be followed: %x %v", b, err)
	}
}

func TestOctalMode(t *testing.T) {
	for m, want := range map[fs.FileMode]string{
		fs.ModeSetuid | 0o755:               "4755",
		fs.ModeSetgid | 0o755:               "2755",
		fs.ModeSetuid | fs.ModeSetgid | 0o4: "6004",
		fs.ModeSticky | 0o777:               "1777",
		0o644:                               "0644",
	} {
		if got := octalMode(m); got != want {
			t.Errorf("%v: %s, want %s", m, got, want)
		}
	}
}
