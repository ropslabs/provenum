package collect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

func TestParseOSReleaseFixtures(t *testing.T) {
	tests := []struct {
		file string
		want model.OSRelease
	}{
		{"debian-11", model.OSRelease{ID: "debian", Name: "Debian GNU/Linux", Version: "11 (bullseye)", VersionID: "11", VersionCodename: "bullseye", PrettyName: "Debian GNU/Linux 11 (bullseye)"}},
		{"debian-12", model.OSRelease{ID: "debian", Name: "Debian GNU/Linux", Version: "12 (bookworm)", VersionID: "12", VersionCodename: "bookworm", PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		{"debian-13", model.OSRelease{ID: "debian", Name: "Debian GNU/Linux", Version: "13 (trixie)", VersionID: "13", VersionCodename: "trixie", PrettyName: "Debian GNU/Linux 13 (trixie)"}},
		{"ubuntu-22.04", model.OSRelease{ID: "ubuntu", IDLike: []string{"debian"}, Name: "Ubuntu", Version: "22.04.5 LTS (Jammy Jellyfish)", VersionID: "22.04", VersionCodename: "jammy", PrettyName: "Ubuntu 22.04.5 LTS"}},
		{"ubuntu-24.04", model.OSRelease{ID: "ubuntu", IDLike: []string{"debian"}, Name: "Ubuntu", Version: "24.04.5 LTS (Noble Numbat)", VersionID: "24.04", VersionCodename: "noble", PrettyName: "Ubuntu 24.04.5 LTS"}},
		{"ubuntu-26.04", model.OSRelease{ID: "ubuntu", IDLike: []string{"debian"}, Name: "Ubuntu", Version: "26.04.1 LTS (Resolute Raccoon)", VersionID: "26.04", VersionCodename: "resolute", PrettyName: "Ubuntu 26.04.1 LTS"}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			b, err := os.ReadFile("../../testdata/osrelease/" + tt.file)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseOSRelease(b)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", *got, tt.want)
			}
			if !IsDebianLike(got) {
				t.Fatal("should be Debian-like")
			}
		})
	}
}

func TestParseOSReleaseSyntax(t *testing.T) {
	in := "# comment\n\nID=\"my\\\"os\"\nID_LIKE='rhel  fedora'\nNAME=Plain\\ Name\nVERSION_ID=\nPRETTY_NAME=\"a \\$b \\\\ c\"\n"
	got, err := ParseOSRelease([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := model.OSRelease{ID: `my"os`, IDLike: []string{"rhel", "fedora"}, Name: "Plain Name", PrettyName: `a $b \ c`}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %+v", *got)
	}
	if IsDebianLike(got) {
		t.Fatal("not Debian-like")
	}

	def, err := ParseOSRelease([]byte("NAME=x\n"))
	if err != nil || def.ID != "linux" {
		t.Fatalf("ID default: %+v %v", def, err)
	}
	for _, bad := range []string{"NOEQUALS\n", "=x\n", "ID=\"open\n", "ID='x\n"} {
		if _, err := ParseOSRelease([]byte(bad)); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestReadOSReleaseLookupOrder(t *testing.T) {
	both := fstest.MapFS{
		"etc/os-release":     {Data: []byte("ID=etc\n")},
		"usr/lib/os-release": {Data: []byte("ID=usr\n")},
	}
	if o, err := ReadOSRelease(both); err != nil || o.ID != "etc" {
		t.Fatalf("got %+v %v", o, err)
	}
	fallback := fstest.MapFS{"usr/lib/os-release": {Data: []byte("ID=usr\n")}}
	if o, err := ReadOSRelease(fallback); err != nil || o.ID != "usr" {
		t.Fatalf("got %+v %v", o, err)
	}
	if _, err := ReadOSRelease(fstest.MapFS{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestOSReleaseCollectorRealRoot(t *testing.T) {
	// The fixture's /etc/os-release is a relative symlink, as on real systems.
	fsys := openFixtureRoot(t, "debian-12")
	res, err := OSReleaseCollector{Root: fsys}.Collect(context.Background(), &Run{})
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	if s.Host.OS.VersionCodename != "bookworm" {
		t.Fatalf("got %+v", s.Host.OS)
	}
	if _, err := (OSReleaseCollector{Root: fstest.MapFS{}}).Collect(context.Background(), &Run{}); err == nil {
		t.Fatal("expected error for missing os-release")
	}
}

func TestHostCollector(t *testing.T) {
	proc := fstest.MapFS{
		"sys/kernel/hostname":       {Data: []byte("web-01\n")},
		"sys/kernel/random/boot_id": {Data: []byte("0f2a6c1e-1111-4a4a-9b9b-222233334444\n")},
	}
	root := fstest.MapFS{"etc/machine-id": {Data: []byte("4c4c4544004d3610804bc4c04f4e4b32\n")}}
	run := &Run{}
	res, err := HostCollector{Root: root, Proc: proc, Machine: func() (string, error) { return "x86_64", nil }}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	want := model.Host{Hostname: "web-01", MachineID: "4c4c4544004d3610804bc4c04f4e4b32", BootID: "0f2a6c1e-1111-4a4a-9b9b-222233334444", Arch: "x86_64"}
	if !reflect.DeepEqual(*s.Host, want) {
		t.Fatalf("got %+v", *s.Host)
	}
	if len(run.warnings()) != 0 {
		t.Fatalf("unexpected warnings %v", run.warnings())
	}

	// Uninitialised machine-id (first boot) and dbus fallback.
	run = &Run{}
	res, err = HostCollector{Root: fstest.MapFS{"etc/machine-id": {Data: []byte("uninitialized\n")}}, Proc: proc}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	s = model.Snapshot{}
	res.Apply(&s)
	if s.Host.MachineID != "" || len(run.warnings()) == 0 {
		t.Fatalf("got %+v warnings %v", s.Host, run.warnings())
	}
	res, err = HostCollector{Root: fstest.MapFS{"var/lib/dbus/machine-id": {Data: []byte("abc\n")}}, Proc: proc}.Collect(context.Background(), &Run{})
	if err != nil {
		t.Fatal(err)
	}
	s = model.Snapshot{}
	res.Apply(&s)
	if s.Host.MachineID != "abc" {
		t.Fatalf("dbus fallback: %+v", s.Host)
	}

	// Nothing readable -> failed.
	_, err = HostCollector{Root: fstest.MapFS{}, Proc: fstest.MapFS{}, Machine: func() (string, error) { return "", errors.New("uname failed") }}.Collect(context.Background(), &Run{})
	if err == nil {
		t.Fatal("expected error")
	}
}

// openFixtureRoot opens testdata/rootfs/<name> through os.Root, like production.
func openFixtureRoot(t *testing.T, name string) fs.FS {
	t.Helper()
	r, err := os.OpenRoot("../../testdata/rootfs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r.FS()
}
