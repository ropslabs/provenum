package actions

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

func TestNormalizeWatch(t *testing.T) {
	tests := []struct {
		kind, value, want string
		ok                bool
	}{
		{store.WatchCVE, " cve-2024-4577 ", "CVE-2024-4577", true},
		{store.WatchCVE, "CVE-2021-44228", "CVE-2021-44228", true},
		{store.WatchCVE, "CVE-2024-123", "", false},
		{store.WatchCVE, "TEMP-0000000-1A2B3C", "", false},
		{store.WatchPackage, "php8.2", "php8.2", true},
		{store.WatchPackage, "php*", "php*", true},
		{store.WatchPackage, "libssl3t64", "libssl3t64", true},
		{store.WatchPackage, "g++-12", "g++-12", true},
		{store.WatchPackage, "PHP8.2", "", false},
		{store.WatchPackage, "php 8.2", "", false},
		{store.WatchPackage, "*", "", false},
		{store.WatchPackage, "a*", "", false},
		{store.WatchPackage, "-php", "", false},
		{store.WatchBinary, "libssl3", "libssl3", true},
		{store.WatchBinary, "libssl3*", "libssl3*", true},
		{store.WatchBinary, "*", "", false},
		{store.WatchImage, "php:*", "php:*", true},
		{store.WatchImage, "docker.io/library/nginx:1.27", "docker.io/library/nginx:1.27", true},
		{store.WatchImage, "ghcr.io/org/app@sha256:abc", "ghcr.io/org/app@sha256:abc", true},
		{store.WatchImage, "*:*", "", false},
		{store.WatchImage, "php:8.2 fpm", "", false},
		{"host", "web-01", "", false},
	}
	for _, tt := range tests {
		got, err := NormalizeWatch(tt.kind, tt.value)
		if tt.ok && (err != nil || got != tt.want) {
			t.Errorf("NormalizeWatch(%s, %q) = %q, %v; want %q", tt.kind, tt.value, got, err, tt.want)
		}
		if !tt.ok && !errors.Is(err, ErrWatchValue) {
			t.Errorf("NormalizeWatch(%s, %q) = %q, %v; want ErrWatchValue", tt.kind, tt.value, got, err)
		}
	}
}

func watchEntries() []store.WatchEntry {
	return []store.WatchEntry{
		{ID: 1, Kind: store.WatchPackage, Value: "php8.2"},
		{ID: 2, Kind: store.WatchCVE, Value: "CVE-2099-0002"},
		{ID: 3, Kind: store.WatchPackage, Value: "libssl*"},
		{ID: 4, Kind: store.WatchImage, Value: "php:*"},
		{ID: 5, Kind: store.WatchCVE, Value: "CVE-2099-9999"},
	}
}

func TestWatchlistMatch(t *testing.T) {
	w := NewWatchlist(append(watchEntries(),
		store.WatchEntry{ID: 6, Kind: store.WatchPackage, Value: "openssl"},
		store.WatchEntry{ID: 7, Kind: store.WatchBinary, Value: "libssl3t64"}))
	ids := func(f store.Finding) []int64 {
		var out []int64
		for _, e := range w.Match(f) {
			out = append(out, e.ID)
		}
		return out
	}
	php := finding(1, "h", "php8.2", "CVE-2099-0002", store.FindingFixAvailable, inUse)
	if got := ids(php); !reflect.DeepEqual(got, []int64{1, 2}) {
		t.Errorf("php8.2 with a watched CVE: %v, want [1 2] (list order)", got)
	}
	// A package entry is a source name: "openssl" matches on every
	// release, whatever its binary packages are called; "libssl*" names no
	// source. A binary entry matches its binary package only.
	bookworm := finding(2, "h", "openssl", "CVE-2099-0001", store.FindingFixAvailable, inUse)
	bookworm.Binaries = []store.FindingBinary{{Name: "openssl"}, {Name: "libssl3"}}
	if got := ids(bookworm); !reflect.DeepEqual(got, []int64{6}) {
		t.Errorf("openssl with libssl3: %v, want [6]", got)
	}
	trixie := bookworm
	trixie.Binaries = []store.FindingBinary{{Name: "openssl"}, {Name: "libssl3t64"}}
	if got := ids(trixie); !reflect.DeepEqual(got, []int64{6, 7}) {
		t.Errorf("openssl with libssl3t64: %v, want [6 7]", got)
	}
	// A source named like a watched binary package is not matched by it.
	named := finding(4, "h", "libssl3t64", "CVE-2099-0001", store.FindingFixAvailable, inUse)
	if got := ids(named); !reflect.DeepEqual(got, []int64{3}) {
		t.Errorf("source libssl3t64: %v, want [3]", got)
	}
	// A binary entry also matches its t64 name, the 64-bit time_t rename
	// of Debian 13 and Ubuntu 24.04 (demo, 2026-12-20): libssl3 watches
	// libssl3t64 too, a pattern its t64 names; a source entry does not.
	t64 := NewWatchlist([]store.WatchEntry{{ID: 1, Kind: store.WatchBinary, Value: "libssl3"},
		{ID: 2, Kind: store.WatchBinary, Value: "libcurl?"}, {ID: 3, Kind: store.WatchPackage, Value: "libssl3"}})
	for _, tc := range []struct {
		source, binary string
		want           []int64
	}{
		{"openssl", "libssl3t64", []int64{1}}, // Ubuntu 24.04, Debian 13
		{"openssl", "libssl3", []int64{1}},    // Debian 12
		{"curl", "libcurl4t64", []int64{2}},
		{"openssl", "libssl3t64-dev", nil},
		{"libssl3t64", "x", nil}, // a source entry gets no t64
		{"openssl", "t64", nil},
	} {
		f := finding(5, "h", tc.source, "CVE-2099-0001", store.FindingFixAvailable, inUse)
		f.Binaries = []store.FindingBinary{{Name: tc.binary}}
		var got []int64
		for _, e := range t64.Match(f) {
			got = append(got, e.ID)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s/%s: %v, want %v", tc.source, tc.binary, got, tc.want)
		}
	}
	for e, want := range map[store.WatchEntry]string{
		{Kind: store.WatchBinary, Value: "libssl3"}:    "also libssl3t64 (renamed for 64-bit time_t)",
		{Kind: store.WatchBinary, Value: "libcurl?"}:   "also the names with t64 appended (renamed for 64-bit time_t)",
		{Kind: store.WatchBinary, Value: "libssl*"}:    "",
		{Kind: store.WatchBinary, Value: "libssl3t64"}: "",
		{Kind: store.WatchPackage, Value: "openssl"}:   "",
	} {
		if got := WatchAlso(e); got != want {
			t.Errorf("WatchAlso(%s %s) = %q, want %q", e.Kind, e.Value, got, want)
		}
	}

	// "php8.2" is the name, not a prefix; image entries match no host
	// finding.
	other := finding(3, "h", "php8.2-extra", "CVE-2099-0001", store.FindingAffected, inUse)
	if got := ids(other); got != nil {
		t.Errorf("php8.2-extra: %v, want none", got)
	}
	// In a container, the image entries of its image match too, by the
	// search's rules; in list order.
	var got []int64
	for _, e := range w.MatchContainer(php, ContainerInfo{Image: "docker.io/library/php:8.2-fpm"}) {
		got = append(got, e.ID)
	}
	if !reflect.DeepEqual(got, []int64{1, 2, 4}) {
		t.Errorf("php8.2 in a php:8.2-fpm container: %v, want [1 2 4]", got)
	}
	if es := w.MatchContainer(other, ContainerInfo{Image: "bitnami/php-fpm:8.2"}); es != nil {
		t.Errorf("php8.2-extra in bitnami/php-fpm: %v, want none (php:* is Docker Hub's php)", es)
	}
	if es := w.MatchImage(ContainerInfo{Image: "php:8.3", ImageID: "sha256:1111"}); len(es) != 1 || es[0].ID != 4 {
		t.Errorf("MatchImage(php:8.3) = %v, want entry 4", es)
	}
	var none *Watchlist
	if none.Match(php) != nil || none.Entries() != nil || NewWatchlist(nil) != nil {
		t.Error("an empty watchlist matches nothing")
	}
}

// TestRateWatched: a watched finding is at least P1 and never lowered by
// use; KEV stays P0 (ADR 0015).
func TestRateWatched(t *testing.T) {
	d := testData()
	d.Watch = NewWatchlist(watchEntries())
	const pkg = "on the watchlist: package php8.2"
	tests := []struct {
		name     string
		src, adv string
		urgency  string
		usage    store.Usage
		want     int
		brief    []string
		use      string
		shown    string
	}{
		{"in use", "php8.2", "CVE-2099-0001", "medium", inUse, P1, []string{pkg}, "used by nginx.service", "used by nginx.service"},
		{"not in use: not lowered", "php8.2", "CVE-2099-0001", "medium", notInUse, P1, []string{pkg},
			"not in use by a running process (watched: stays P1)", ""},
		{"use unknown", "php8.2", "CVE-2099-0001", "low", useUnknown, P1, []string{pkg},
			"use unknown (procmaps failed): not lowered", "use unknown (procmaps failed)"},
		{"Debian unimportant", "php8.2", "CVE-2099-0001", "unimportant", inUse, P1, []string{pkg}, "used by nginx.service", "used by nginx.service"},
		{"watched CVE", "zlib", "CVE-2099-0002", "low", notInUse, P1, []string{"on the watchlist: CVE-2099-0002"},
			"not in use by a running process (watched: stays P1)", ""},
		{"both", "php8.2", "CVE-2099-0002", "low", inUse, P1, []string{"on the watchlist: package php8.2, CVE-2099-0002"},
			"used by nginx.service", "used by nginx.service"},
		// Already an alert: the reason is added, the priority stays.
		{"KEV", "php8.2", "CVE-2021-4034", "high", notInUse, P0, nil, "not in use by a running process (KEV: stays P0)", ""},
		{"EPSS above the threshold", "php8.2", "CVE-2099-0062", "medium", inUse, P1, nil, "used by nginx.service", "used by nginx.service"},
		{"not watched", "zlib", "CVE-2099-0001", "medium", notInUse, P3, nil, "not in use by a running process (P2 → P3)",
			"not in use by a running process (P2 → P3)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := finding(1, "h", tt.src, tt.adv, store.FindingFixAvailable, tt.usage)
			f.Urgency = tt.urgency
			r := rate(f, d)
			if r.p != tt.want || !reflect.DeepEqual(r.brief, tt.brief) || r.use != tt.use || r.shown != tt.shown {
				t.Errorf("rate = P%d brief %q use %q shown %q; want P%d %q %q %q", r.p, r.brief, r.use, r.shown,
					tt.want, tt.brief, tt.use, tt.shown)
			}
			watched := slices.ContainsFunc(r.basis, func(b string) bool { return len(b) > 17 && b[:17] == "on the watchlist:" })
			if watched != (tt.name != "not watched") {
				t.Errorf("basis %q: watch reason present = %v", r.basis, watched)
			}
		})
	}
}

// TestBuildWatched: the upgrade of a watched package is an alert, its
// reason the watchlist entry for all its advisories.
func TestBuildWatched(t *testing.T) {
	hosts := map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}, "id-b": {ID: "id-b", Name: "b"}}
	in := Input{Now: now, Hosts: hosts, Data: testData(), Findings: []store.Finding{
		finding(1, "id-a", "php8.2", "CVE-2099-0001", store.FindingFixAvailable, inUse),
		finding(2, "id-a", "php8.2", "CVE-2099-0033", store.FindingFixAvailable, inUse),
		finding(3, "id-b", "php8.2", "CVE-2099-0001", store.FindingFixAvailable, notInUse),
	}}
	key := UpgradeKey(store.Group{Ecosystem: bookworm, Source: "php8.2"})
	if a := byKey(Build(in))[key]; a.Priority != P2 {
		t.Fatalf("without the watchlist: P%d, want P2", a.Priority)
	}
	in.Data.Watch = NewWatchlist(watchEntries())
	a := byKey(Build(in))[key]
	if a.Priority != P1 {
		t.Fatalf("watched: P%d, want P1", a.Priority)
	}
	for _, tg := range a.Targets {
		if tg.Priority != P1 {
			t.Errorf("target %s: P%d, want P1 (not in use does not lower a watched package)", tg.HostID, tg.Priority)
		}
	}
	want := []string{"2 CVEs: on the watchlist: package php8.2 (1 to 2 of 2 hosts)", "used by nginx.service"}
	if !reflect.DeepEqual(a.Reasons, want) {
		t.Errorf("reasons = %q, want %q", a.Reasons, want)
	}
}

// TestSummariseWatched: every entry says where its open findings stand,
// those without an action included; unmatched hosts are counted apart.
func TestSummariseWatched(t *testing.T) {
	hosts := map[string]store.Host{}
	states := map[string]store.MatchState{}
	for _, n := range []string{"a", "b", "c", "new"} {
		hosts["id-"+n] = store.Host{ID: "id-" + n, Name: n}
		if n != "new" {
			states["id-"+n] = store.MatchState{HostID: "id-" + n, Status: store.MatchMatched}
		}
	}
	unconfirmed := finding(4, "id-c", "zlib", "CVE-2099-0002", store.FindingAffected, inUse)
	unconfirmed.Unconfirmed = "tracker status undetermined"
	notInstallable := finding(5, "id-b", "php8.2", "CVE-2099-0033", store.FindingFixPublished, inUse)
	notInstallable.Reasons = []string{"package lists 9 days old"}
	container := finding(6, "id-a", "php8.2", "CVE-2099-0002", store.FindingAffected, inUse)
	container.Scope = 3
	data := testData()
	data.Watch = NewWatchlist(watchEntries())
	in := Input{Now: now, Hosts: hosts, States: states, Data: data, Findings: []store.Finding{
		finding(1, "id-a", "php8.2", "CVE-2099-0001", store.FindingFixAvailable, inUse),
		finding(2, "id-b", "php8.2", "CVE-2099-0001", store.FindingFixAvailable, inUse),
		finding(3, "id-a", "zlib", "CVE-2099-0002", store.FindingAffected, inUse),
		unconfirmed, notInstallable, container,
		finding(7, "id-gone", "php8.2", "CVE-2099-0001", store.FindingFixAvailable, inUse), // archived
	}}
	o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})
	want := []WatchedItem{
		{Entry: watchEntries()[0], Hosts: 2, Action: 2, NotInstallable: 1, Advisories: 2, Sources: []string{"php8.2 (Debian bookworm)"}},
		{Entry: watchEntries()[1], Hosts: 2, NoFix: 1, Unconfirmed: 1, Advisories: 1, Sources: []string{"zlib (Debian bookworm)"}},
		{Entry: watchEntries()[2]},
		{Entry: watchEntries()[3]},
		{Entry: watchEntries()[4]},
	}
	if !reflect.DeepEqual(o.Watched, want) {
		t.Errorf("watched:\n got %+v\nwant %+v", o.Watched, want)
	}
	if o.WatchUnmatched != 1 {
		t.Errorf("unmatched hosts = %d, want 1 (new)", o.WatchUnmatched)
	}
	if !o.Watched[0].WithoutAction() || !o.Watched[1].WithoutAction() || o.Watched[2].WithoutAction() {
		t.Error("WithoutAction: php8.2 (not installable) and the CVE (no fix, unconfirmed) have findings no action fixes")
	}
	in.Data.Watch = nil
	if o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause}); o.Watched != nil || o.WatchUnmatched != 0 {
		t.Errorf("without a watchlist: %+v, %d", o.Watched, o.WatchUnmatched)
	}
}

type fakeSources map[string][]string // name -> sources; a source maps to itself

func (f fakeSources) PackageSources(_ context.Context, name string) (bool, []string, error) {
	srcs := f[name]
	if slices.Contains(srcs, name) {
		return true, nil, nil
	}
	return false, srcs, nil
}

func TestResolveWatch(t *testing.T) {
	src := fakeSources{"openssl": {"openssl"}, "libssl3": {"openssl"}, "libssl3t64": {"openssl"},
		"libfoo1": {"foo", "foo-legacy"}}
	tests := []struct {
		kind, value string
		want        string // the stored value
		from, note  string
		err         error
	}{
		{store.WatchPackage, "openssl", "openssl", "", "", nil},
		{store.WatchPackage, "libssl3", "openssl", "libssl3", "libssl3 → watching source openssl", nil},
		{store.WatchPackage, "libssl3t64", "openssl", "libssl3t64", "libssl3t64 → watching source openssl", nil},
		{store.WatchPackage, "libssl*", "libssl*", "", "", nil},
		{store.WatchPackage, "php8.4", "php8.4", "", "no host has a package called php8.4 yet; watching it as a source package name", nil},
		{store.WatchPackage, "libfoo1", "", "", "", ErrWatchAmbiguous},
		{store.WatchBinary, "libssl3", "libssl3", "", "", nil},
		{store.WatchCVE, "CVE-2099-0001", "CVE-2099-0001", "", "", nil},
	}
	for _, tt := range tests {
		r, err := ResolveWatch(context.Background(), src, store.WatchEntry{Kind: tt.kind, Value: tt.value})
		if tt.err != nil {
			if !errors.Is(err, tt.err) {
				t.Errorf("%s %s: err %v, want %v", tt.kind, tt.value, err, tt.err)
			}
			continue
		}
		if err != nil || r.Entry.Kind != tt.kind || r.Entry.Value != tt.want || r.From != tt.from || r.Note != tt.note {
			t.Errorf("%s %s = %+v, %v; want %q from %q note %q", tt.kind, tt.value, r, err, tt.want, tt.from, tt.note)
		}
	}
	_, err := ResolveWatch(context.Background(), src, store.WatchEntry{Kind: store.WatchPackage, Value: "libfoo1"})
	if err == nil || err.Error() != "ambiguous package name: libfoo1 is built from foo and foo-legacy on your hosts; watch one of these source packages, or this binary package only" {
		t.Errorf("ambiguous: %v", err)
	}
}
