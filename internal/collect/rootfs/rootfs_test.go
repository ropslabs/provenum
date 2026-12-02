package rootfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/os-release": "etc/os-release",
		"etc/os-release":  "etc/os-release",
		"/":               ".",
		"":                ".",
		"/a/../../b":      "b",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// realRoot builds a directory tree with relative, absolute and escaping symlinks.
func realRoot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "usr/lib"), 0o755))
	must(os.MkdirAll(filepath.Join(dir, "etc/alternatives"), 0o755))
	must(os.MkdirAll(filepath.Join(dir, "run"), 0o755))
	must(os.MkdirAll(filepath.Join(dir, "var"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "usr/lib/os-release"), []byte("ID=debian\n"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "run/reboot-required"), []byte("*** System restart required ***\n"), 0o644))
	must(os.Symlink("../usr/lib/os-release", filepath.Join(dir, "etc/os-release")))
	must(os.Symlink("/usr/lib/os-release", filepath.Join(dir, "etc/alternatives/abs")))
	must(os.Symlink("/run", filepath.Join(dir, "var/run")))
	must(os.Symlink("../../../../../../etc/passwd", filepath.Join(dir, "etc/escape")))
	must(os.Symlink("loop2", filepath.Join(dir, "etc/loop1")))
	must(os.Symlink("loop1", filepath.Join(dir, "etc/loop2")))
	return dir
}

func TestResolveAndRead(t *testing.T) {
	fsys, closer, err := Open(realRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()

	tests := []struct {
		path    string
		want    string
		wantErr bool
	}{
		{path: "/etc/os-release", want: "ID=debian\n"},
		{path: "/etc/alternatives/abs", want: "ID=debian\n"},
		{path: "/var/run/reboot-required", want: "*** System restart required ***\n"},
		// An escaping relative link is clamped at the root, like chroot: it
		// resolves to /etc/passwd inside the root, which does not exist.
		{path: "/etc/escape", wantErr: true},
		{path: "/etc/loop1", wantErr: true},
		{path: "/missing", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			b, err := ReadFile(fsys, tt.path, 0)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", b)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tt.want {
				t.Fatalf("got %q, want %q", b, tt.want)
			}
		})
	}
}

func TestResolveLoop(t *testing.T) {
	fsys, closer, err := Open(realRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closer.Close() }()
	if _, err := Resolve(fsys, "/etc/loop1"); !errors.Is(err, ErrTooManyLinks) {
		t.Fatalf("got %v, want ErrTooManyLinks", err)
	}
}

func TestReadFileLimit(t *testing.T) {
	fsys := fstest.MapFS{"big": {Data: make([]byte, 100)}}
	if _, err := ReadFile(fsys, "/big", 10); err == nil {
		t.Fatal("expected size limit error")
	}
	if b, err := ReadFile(fsys, "/big", 100); err != nil || len(b) != 100 {
		t.Fatalf("got %d bytes, %v", len(b), err)
	}
}

func TestMapFSSymlinks(t *testing.T) {
	fsys := fstest.MapFS{
		"usr/bin/bash": {Data: []byte("elf")},
		"bin":          {Data: []byte("usr/bin"), Mode: fs.ModeSymlink},
	}
	got, err := Resolve(fsys, "/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	if got != "usr/bin/bash" {
		t.Fatalf("Resolve = %q", got)
	}
	if !Exists(fsys, "/bin/bash") || Exists(fsys, "/bin/zsh") {
		t.Fatal("Exists mismatch")
	}
	fi, err := Stat(fsys, "/bin/bash")
	if err != nil || fi.Size() != 3 {
		t.Fatalf("Stat: %v %v", fi, err)
	}
	if got, _ := Resolve(fsys, "/"); got != "." {
		t.Fatalf("Resolve(/) = %q", got)
	}
}

type plainFS struct{ fs.FS }

func TestResolveWithoutReadLink(t *testing.T) {
	got, err := Resolve(plainFS{fstest.MapFS{}}, "/a/./b/../c")
	if err != nil || got != "a/c" {
		t.Fatalf("got %q, %v", got, err)
	}
}
