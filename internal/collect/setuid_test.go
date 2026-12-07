package collect

import (
	"context"
	"io/fs"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

// setuidRoot is a merged-/usr host: dpkg registers /bin/mount, which is
// /usr/bin/mount on disk. Modes are those of Debian 12.
func setuidRoot() fstest.MapFS {
	exe := func(m fs.FileMode) *fstest.MapFile { return &fstest.MapFile{Data: []byte("\x7fELF"), Mode: m} }
	return fstest.MapFS{
		"bin":                           {Data: []byte("usr/bin"), Mode: fs.ModeSymlink},
		"var/lib/dpkg/info/passwd.list": {Data: []byte("/usr/bin/passwd\n/usr/bin/chage\n/usr/share/doc/passwd/copyright\n")},
		"var/lib/dpkg/info/sudo.list":   {Data: []byte("/usr/bin\n/usr/bin/sudo\n/usr/bin/sudoedit\n")},
		"var/lib/dpkg/info/mount.list":  {Data: []byte("/bin/mount\n")},
		"var/lib/dpkg/info/bash.list":   {Data: []byte("/usr/bin/bash\n")},
		"var/lib/dpkg/info/fuse3.list":  {Data: []byte("/usr/bin/fusermount3\n")}, // removed by the admin
		// A setuid file in a skipped tree is not looked at.
		"var/lib/dpkg/info/odd.list":     {Data: []byte("/usr/share/odd/helper\n")},
		"usr/bin":                        {Mode: fs.ModeDir | 0o755},
		"usr/bin/passwd":                 exe(fs.ModeSetuid | 0o755),
		"usr/bin/chage":                  exe(fs.ModeSetgid | 0o755),
		"usr/bin/sudo":                   exe(fs.ModeSetuid | 0o755),
		"usr/bin/sudoedit":               {Data: []byte("sudo"), Mode: fs.ModeSymlink}, // never followed
		"usr/bin/mount":                  exe(fs.ModeSetuid | 0o755),
		"usr/bin/bash":                   exe(0o755),
		"usr/share/odd/helper":           exe(fs.ModeSetuid | 0o755),
		"usr/share/doc/passwd/copyright": {Data: []byte("text"), Mode: 0o644},
	}
}

func setuidRun(t *testing.T, root fs.FS) *Run {
	t.Helper()
	pkgs := []model.Package{}
	for _, n := range []string{"passwd", "sudo", "mount", "bash", "fuse3", "odd"} {
		pkgs = append(pkgs, model.Package{Name: n, Arch: "amd64", Status: "installed"})
	}
	ix, err := BuildFileIndex(root, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: ix}}}
}

func TestSetuid(t *testing.T) {
	root := setuidRoot()
	res, err := SetuidCollector{Root: root}.Collect(context.Background(), setuidRun(t, root))
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	want := []model.SetuidFile{
		{Path: "/usr/bin/chage", Package: "passwd:amd64", Mode: "2755"},
		{Path: "/usr/bin/mount", Package: "mount:amd64", Mode: "4755"},
		{Path: "/usr/bin/passwd", Package: "passwd:amd64", Mode: "4755"},
		{Path: "/usr/bin/sudo", Package: "sudo:amd64", Mode: "4755"},
	}
	if !reflect.DeepEqual(s.SetuidFiles, want) {
		t.Errorf("got %+v\nwant %+v", s.SetuidFiles, want)
	}
}

func TestSetuidNoneFound(t *testing.T) {
	root := fstest.MapFS{
		"var/lib/dpkg/info/bash.list": {Data: []byte("/usr/bin/bash\n")},
		"usr/bin/bash":                {Data: []byte("\x7fELF"), Mode: 0o755},
	}
	res, err := SetuidCollector{Root: root}.Collect(context.Background(), setuidRun(t, root))
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	if s.SetuidFiles == nil || len(s.SetuidFiles) != 0 {
		t.Errorf("success without setuid files must be an empty list, not omitted: %#v", s.SetuidFiles)
	}
}

func TestSetuidWithoutIndexFails(t *testing.T) {
	_, err := SetuidCollector{Root: setuidRoot()}.Collect(context.Background(), &Run{})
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

func TestSetuidUncheckedFileFails(t *testing.T) {
	root := lstatDeniedFS{setuidRoot()}
	_, err := SetuidCollector{Root: root}.Collect(context.Background(), setuidRun(t, setuidRoot()))
	if err == nil || !strings.Contains(err.Error(), "could not check 1 package files, e.g. /usr/bin/sudo") {
		t.Fatalf("an unchecked file may be setuid: the collector must fail: %v", err)
	}
}

func TestSetuidTooMany(t *testing.T) {
	root := fstest.MapFS{}
	var list strings.Builder
	for i := range maxSetuidFiles + 1 {
		p := "usr/bin/s" + strconv.Itoa(i)
		list.WriteString("/" + p + "\n")
		root[p] = &fstest.MapFile{Mode: fs.ModeSetuid | 0o755}
	}
	root["var/lib/dpkg/info/many.list"] = &fstest.MapFile{Data: []byte(list.String())}
	_, err := SetuidCollector{Root: root}.Collect(context.Background(), setuidRun(t, root))
	if err == nil || !strings.Contains(err.Error(), "more than 1000") {
		t.Fatalf("err %v", err)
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
