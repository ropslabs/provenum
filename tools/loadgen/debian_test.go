package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

const fixtures = "../../testdata/loadgen/"

// gzipped writes a gzip-compressed copy of a fixture: loadgen reads both.
func gzipped(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(fixtures + name)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	p := filepath.Join(t.TempDir(), name+".gz")
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func testPool(t *testing.T) *debianPool {
	t.Helper()
	p, err := loadDebianPool([]string{fixtures + "old-main", gzipped(t, "old-security")},
		[]string{fixtures + "new-main", fixtures + "new-security"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDebianPool(t *testing.T) {
	p := testPool(t)
	if want := []string{"base-files:amd64", "bsdutils:amd64"}; !slices.Equal(p.core, want) {
		t.Errorf("core %v, want %v", p.core, want)
	}
	// Games and browsers are not on servers; contrib/python counts as python.
	if want := []string{"libssl3:amd64", "nginx:amd64", "python3-yaml:amd64"}; !slices.Equal(p.rest, want) {
		t.Errorf("rest %v, want %v", p.rest, want)
	}
	// The highest version across the files of a date; Source with version.
	if d := p.old["libssl3:amd64"]; d.version != "3.0.15-1~deb12u1" || d.src != "openssl" || d.srcVersion != d.version || !d.security {
		t.Errorf("old libssl3 %+v", d)
	}
	if d := p.old["bsdutils:amd64"]; d.src != "util-linux" || d.srcVersion != "2.38.1-5" || d.version != "1:2.38.1-5+b1" {
		t.Errorf("bsdutils %+v", d)
	}
}

func TestDebianHostPackages(t *testing.T) {
	p := testPool(t)
	rng := rand.New(rand.NewPCG(1, 2))
	h := p.pick(rng, 10, 0)
	if len(h.keys) != 5 {
		t.Fatalf("picked %v", h.keys)
	}
	pkgs, avail := p.packages(h)
	ver := map[string]string{}
	for _, pk := range pkgs {
		ver[pk.Name] = pk.Version
	}
	if ver["libssl3"] != "3.0.15-1~deb12u1" || ver["base-files"] != "12.4+deb12u5" {
		t.Errorf("installed %v", ver)
	}
	i := slices.IndexFunc(avail, func(a model.AvailablePackage) bool { return a.Name == "libssl3" })
	if i < 0 || avail[i].Versions[0].Version != "3.0.17-1~deb12u2" || !slices.Equal(avail[i].Versions[0].Lists, []string{"security"}) {
		t.Errorf("available %+v", avail)
	}
	h.upgrade(rng, 50)
	pkgs, _ = p.packages(h)
	for _, pk := range pkgs {
		if pk.Name == "libssl3" && pk.Version != "3.0.17-1~deb12u2" {
			t.Errorf("after upgrade: %+v", pk)
		}
	}
}

func TestDebianSnapshot(t *testing.T) {
	f := newFleet(simOptions{Seed: 1, Debian: testPool(t)})
	h := f.host(0, "web-01")
	raw, err := h.snapshot(time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	ok := slices.ContainsFunc(s.Collectors, func(c model.CollectorRun) bool { return c.Name == "aptsources" && c.Status == model.StatusOK })
	if !ok || len(s.Packages) != 5 || len(s.AptLists) != 2 || len(s.Available) != 5 || len(s.AptSources) != 1 {
		t.Errorf("collectors %+v, %d packages, %d lists, %d available", s.Collectors, len(s.Packages), len(s.AptLists), len(s.Available))
	}
}

func TestPackagesFlagsGoTogether(t *testing.T) {
	err := run(context.Background(), options{token: "x", hosts: 1, concurrency: 1, interval: time.Minute, packagesOld: "a"}, &bytes.Buffer{})
	if err == nil || err.Error() != "-packages-old and -packages-new go together" {
		t.Errorf("%v", err)
	}
}
