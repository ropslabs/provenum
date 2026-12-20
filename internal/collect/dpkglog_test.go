package collect

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// replacing is procmaps' attribution with one host process (pid 812,
// nginx.service) mapping deleted files of the given packages, and one
// container process mapping a deleted file of libssl3 (left out: the
// container's files are not the host's packages).
func replacing(pkgs ...string) *Run {
	host := Process{PID: 812, Comm: "nginx", Kind: model.WorkloadUnit, Unit: "nginx.service", Indexed: true}
	for _, p := range pkgs {
		host.Files = append(host.Files, MappedFile{Path: "/usr/lib/" + p, Package: p, Deleted: true})
	}
	ct := Process{PID: 4510, Kind: model.WorkloadContainer, ContainerID: ctID, Indexed: true,
		Files: []MappedFile{{Path: "/usr/lib/libssl.so.3", Package: "libssl3:amd64", Deleted: true}}}
	return &Run{results: map[string]Result{"procmaps": &ProcMapsResult{Processes: []Process{host, ct}}}}
}

func collectDpkgLog(t *testing.T, root fstest.MapFS, run *Run) *model.PackageLog {
	t.Helper()
	res, err := DpkgLogCollector{Root: root}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	res.Apply(&s)
	return s.PackageLog
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func utc(s string) time.Time {
	t, err := time.Parse(time.DateTime, s)
	if err != nil {
		panic(err)
	}
	return t
}

// The real log of an upgrade (testdata/dpkglog): the time of each upgrade
// is when its new files were unpacked, not its "upgrade" line; only the
// packages still loaded are reported.
func TestDpkgLogRealUpgrade(t *testing.T) {
	log, err := os.ReadFile("../../testdata/dpkglog/debian-12-upgrade.log")
	if err != nil {
		t.Fatal(err)
	}
	root := fstest.MapFS{"var/log/dpkg.log": {Data: log}} // no /etc/localtime: UTC, as in the container
	got := collectDpkgLog(t, root, replacing("libc6:amd64", "tzdata:all", "login:amd64", "libssl3:amd64"))
	want := &model.PackageLog{Since: utc("2026-12-20 16:11:08"), Upgrades: []model.PackageUpgrade{
		{Time: utc("2026-12-20 16:11:12"), Package: "libc6:amd64", From: "2.36-9", To: "2.36-9+deb12u15"},
		{Time: utc("2026-12-20 16:11:18"), Package: "login:amd64", From: "1:4.13+dfsg1-1+b1", To: "1:4.13.1+dfsg1-0+deb12u1"},
		{Time: utc("2026-12-20 16:11:49"), Package: "tzdata:all", From: "2023c-5", To: "2026f-0+deb12u1"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// Rotated logs are read newest first, plain and gzip-compressed, in the
// root's time zone (summer and winter time); Since is the oldest entry.
func TestDpkgLogRotatedAndLocalTime(t *testing.T) {
	berlin, err := os.ReadFile("../../testdata/dpkglog/Europe-Berlin")
	if err != nil {
		t.Fatal(err)
	}
	line := func(at, action string) string { return at + " " + action + "\n" }
	root := fstest.MapFS{
		"etc/localtime": {Data: berlin},
		"var/log/dpkg.log": {Data: []byte(line("2026-12-01 06:00:00", "startup archives unpack") +
			line("2026-12-01 06:00:01", "upgrade libssl3:amd64 3.0.17-1~deb12u2 3.0.17-1~deb12u3") +
			line("2026-12-01 06:00:02", "status unpacked libssl3:amd64 3.0.17-1~deb12u3"))},
		"var/log/dpkg.log.1": {Data: []byte(line("2026-11-02 06:00:00", "startup archives unpack") +
			line("2026-11-02 06:00:01", "upgrade nginx:amd64 1.22.1-9+deb12u2 1.22.1-9+deb12u3"))},
		"var/log/dpkg.log.2.gz": {Data: gzipped(t, line("2026-07-01 12:00:00", "startup archives unpack")+
			line("2026-07-01 12:00:05", "upgrade libssl3:amd64 3.0.16-1~deb12u1 3.0.17-1~deb12u2")+
			line("2026-07-01 12:00:07", "status unpacked libssl3:amd64 3.0.17-1~deb12u2"))},
		// No dpkg.log.3*: dpkg.log.4.gz is not read (the history would have a hole).
		"var/log/dpkg.log.4.gz": {Data: gzipped(t, line("2025-01-01 12:00:00", "upgrade libssl3:amd64 3.0.1 3.0.2"))},
		"var/log/dpkg.log.old":  {Data: []byte(line("2020-01-01 12:00:00", "upgrade libssl3:amd64 1 2"))},
	}
	got := collectDpkgLog(t, root, replacing("libssl3:amd64"))
	want := &model.PackageLog{Since: utc("2026-07-01 10:00:00"), Upgrades: []model.PackageUpgrade{
		{Time: utc("2026-07-01 10:00:07"), Package: "libssl3:amd64", From: "3.0.16-1~deb12u1", To: "3.0.17-1~deb12u2"},
		{Time: utc("2026-12-01 05:00:02"), Package: "libssl3:amd64", From: "3.0.17-1~deb12u2", To: "3.0.17-1~deb12u3"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// A rotated log that cannot be read ends the history there, with a
// warning: Since is the oldest entry of the logs read before it.
func TestDpkgLogDamagedRotatedLog(t *testing.T) {
	root := fstest.MapFS{
		"var/log/dpkg.log":      {Data: []byte("2026-12-01 06:00:00 upgrade libssl3:amd64 1 2\n")},
		"var/log/dpkg.log.1":    {Data: []byte("2026-11-01 06:00:00 upgrade libssl3:amd64 0.9 1\n")},
		"var/log/dpkg.log.2.gz": {Data: []byte("not gzip")},
		"var/log/dpkg.log.3.gz": {Data: gzipped(t, "2026-09-01 06:00:00 upgrade libssl3:amd64 0.8 0.9\n")},
	}
	run := replacing("libssl3:amd64")
	got := collectDpkgLog(t, root, run)
	if !got.Since.Equal(utc("2026-11-01 06:00:00")) || len(got.Upgrades) != 2 || got.Upgrades[0].From != "0.9" {
		t.Errorf("got %+v", got)
	}
	if w := run.warnings(); len(w) != 1 || !strings.Contains(w[0], "/var/log/dpkg.log.2.gz") {
		t.Errorf("warnings: %v", w)
	}
}

// Only a container process maps replaced files (replacing always adds
// one): nothing of the host's to look up.
func TestDpkgLogNothingToLookUp(t *testing.T) {
	// Not read at all: a damaged /etc/localtime would fail the collector.
	root := fstest.MapFS{"etc/localtime": {Data: []byte("damaged")},
		"var/log/dpkg.log": {Data: []byte("2026-12-01 06:00:00 upgrade libssl3:amd64 1 2\n")}}
	got := collectDpkgLog(t, root, replacing())
	if !got.Since.IsZero() || got.Upgrades == nil || len(got.Upgrades) != 0 {
		t.Errorf("got %+v, want an empty list", got)
	}
}

func TestDpkgLogNoLog(t *testing.T) {
	for name, root := range map[string]fstest.MapFS{
		"no /var/log":  {"etc/hostname": {Data: []byte("x\n")}},
		"no dpkg.log":  {"var/log/syslog": {Data: []byte("x\n")}},
		"empty log":    {"var/log/dpkg.log": {Data: nil}},
		"rotated only": {"var/log/dpkg.log.1": {Data: []byte("2026-12-01 06:00:00 upgrade libssl3:amd64 1 2\n")}},
	} {
		got := collectDpkgLog(t, root, replacing("libssl3:amd64"))
		if !got.Since.IsZero() || len(got.Upgrades) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestDpkgLogSkippedWithoutProcmaps(t *testing.T) {
	_, err := DpkgLogCollector{Root: fstest.MapFS{}}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrSkipped) {
		t.Errorf("err = %v, want skipped", err)
	}
}

func TestDpkgLogBadLocaltimeFails(t *testing.T) {
	root := fstest.MapFS{"etc/localtime": {Data: []byte("damaged")}, "var/log/dpkg.log": {Data: []byte("")}}
	if _, err := (DpkgLogCollector{Root: root}).Collect(context.Background(), replacing("libssl3:amd64")); err == nil ||
		!strings.Contains(err.Error(), "/etc/localtime") {
		t.Errorf("err = %v", err)
	}
}

// Beyond maxUpgrades the newest are kept, and Since moves to the oldest
// kept: the history is complete from there.
func TestDpkgLogCapsUpgrades(t *testing.T) {
	var b strings.Builder
	start := utc("2020-01-01 00:00:00")
	for i := range maxUpgrades + 10 {
		fmt.Fprintf(&b, "%s upgrade libssl3:amd64 %d %d\n", start.Add(time.Duration(i)*time.Hour).Format(time.DateTime), i, i+1)
	}
	run := replacing("libssl3:amd64")
	got := collectDpkgLog(t, fstest.MapFS{"var/log/dpkg.log": {Data: []byte(b.String())}}, run)
	if len(got.Upgrades) != maxUpgrades || got.Upgrades[0].From != "10" || !got.Since.Equal(got.Upgrades[0].Time) {
		t.Errorf("%d upgrades, first %+v, since %v", len(got.Upgrades), got.Upgrades[0], got.Since)
	}
	if len(run.warnings()) != 1 {
		t.Errorf("warnings: %v", run.warnings())
	}
}
