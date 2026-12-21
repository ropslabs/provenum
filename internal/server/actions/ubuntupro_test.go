package actions

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// ubuntuEOL: endoflife.date's Ubuntu cycles as the feed stores them
// (standard support ends at eol); 20.04 ended on 2025-05-31.
var ubuntuEOL = []store.EOLRelease{
	{Product: "ubuntu", Release: "26.04", LTS: true, EOLFrom: "2031-05-31"},
	{Product: "ubuntu", Release: "24.04", LTS: true, EOLFrom: "2029-05-31"},
	{Product: "ubuntu", Release: "22.04", LTS: true, EOLFrom: "2027-06-01"},
	{Product: "ubuntu", Release: "20.04", LTS: true, EOLFrom: "2025-05-31", EOL: true},
}

// proRows: curl's three advisories only Ubuntu Pro fixes in 20.04. 22.04
// fixes 0301, lists 0302 without a fix and does not list 0303; 24.04
// fixes 0301 and 0302 and has 0303 only in Ubuntu Pro.
var proRows = []store.UbuntuAdvisory{
	{Release: "20.04", Source: "curl", Advisory: "CVE-2099-0301", Pro: true, FixedVersion: "7.68.0-1ubuntu2.25+esm1", Priority: "medium"},
	{Release: "20.04", Source: "curl", Advisory: "CVE-2099-0302", Pro: true, FixedVersion: "7.68.0-1ubuntu2.25+esm1", Priority: "medium"},
	{Release: "20.04", Source: "curl", Advisory: "CVE-2099-0303", Pro: true, FixedVersion: "7.68.0-1ubuntu2.25+esm1", Priority: "low"},
	{Release: "22.04", Source: "curl", Advisory: "CVE-2099-0301", FixedVersion: "7.81.0-1ubuntu1.20", Priority: "medium"},
	{Release: "22.04", Source: "curl", Advisory: "CVE-2099-0302", Priority: "medium"},
	{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0301", FixedVersion: "8.5.0-2ubuntu10.6", Priority: "medium"},
	{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0302", FixedVersion: "8.5.0-2ubuntu10.6", Priority: "medium"},
	{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0303", Pro: true, FixedVersion: "8.5.0-2ubuntu10.6+esm1", Priority: "low"},
}

// The releases with standard support come from fresh endoflife.date data,
// only those Canonical's data has; without data, or with stale data, they
// are unknown, never guessed.
func TestNewUbuntuReleases(t *testing.T) {
	m, err := feeds.LoadEOLMap()
	if err != nil {
		t.Fatal(err)
	}
	fresh := store.FeedState{Gen: 1, LastSuccess: now.Add(-time.Hour)}
	releases := []string{"20.04", "22.04", "24.04"} // 26.04 not imported
	u := NewUbuntuReleases(m, ubuntuEOL, fresh, 72*time.Hour, releases, proRows, now)
	want := []SupportedRelease{{"22.04", "2027-06-01"}, {"24.04", "2029-05-31"}}
	if u.Unknown != "" || !reflect.DeepEqual(u.Supported, want) {
		t.Errorf("supported %+v (%q), want %+v", u.Supported, u.Unknown, want)
	}
	for _, tc := range []struct {
		release, adv string
		sources      []string
		want         releaseFix
	}{
		{"22.04", "CVE-2099-0301", []string{"curl"}, releaseFixed},
		{"22.04", "CVE-2099-0302", []string{"curl"}, releaseNoFix},
		{"22.04", "CVE-2099-0303", []string{"curl"}, releaseUnlisted},
		{"24.04", "CVE-2099-0303", []string{"curl"}, releaseNoFix}, // only in Ubuntu Pro there
		{"24.04", "CVE-2099-0301", []string{"curl", "curl-other"}, releaseUnlisted},
		{"22.04", "CVE-2099-0302", []string{"curl-other", "curl"}, releaseNoFix},
	} {
		if got := u.fix(tc.release, tc.adv, tc.sources); got != tc.want {
			t.Errorf("%s %s %v: %d, want %d", tc.release, tc.adv, tc.sources, got, tc.want)
		}
	}
	if u := NewUbuntuReleases(m, nil, store.FeedState{}, 72*time.Hour, releases, proRows, now); u.Supported != nil ||
		u.Unknown != "no endoflife.date data yet: which releases have standard support is unknown" {
		t.Errorf("no data: %+v", u)
	}
	stale := store.FeedState{Gen: 1, LastSuccess: now.Add(-100 * time.Hour)}
	if u := NewUbuntuReleases(m, ubuntuEOL, stale, 72*time.Hour, releases, proRows, now); u.Supported != nil ||
		!strings.HasPrefix(u.Unknown, "the endoflife.date data is stale") {
		t.Errorf("stale: %+v", u)
	}
}

// TestUbuntuProImageActions: the fixes only Ubuntu Pro has in the running
// containers of an image make one image-rebuild of variant ubuntu-pro,
// rated like the other image actions, naming the newer releases with
// standard support and how many of its fixes their standard archive has
// ("N of M"), those without a fix there and the unknown ones apart.
func TestUbuntuProImageActions(t *testing.T) {
	m, err := feeds.LoadEOLMap()
	if err != nil {
		t.Fatal(err)
	}
	u := NewUbuntuReleases(m, ubuntuEOL, store.FeedState{Gen: 1, LastSuccess: now}, 0, []string{"20.04", "22.04", "24.04"}, proRows, now)
	in := Input{Now: now, Hosts: map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}}, Ubuntu: &u, Containers: map[int64]ContainerInfo{
		1: {HostID: "id-a", Name: "web", Image: "ubuntu:20.04", RepoDigests: pulled("ubuntu"), Running: true},
		2: {HostID: "id-a", Name: "api", Image: "ubuntu:20.04", RepoDigests: pulled("ubuntu"), Running: true},
		3: {HostID: "id-a", Name: "built", Image: "ubuntu:20.04", RepoDigests: pulled("ubuntu"), Running: true}, // built with Pro
		4: {HostID: "id-a", Name: "shop", Image: "shop", ImageID: "sha256:0123456789abcdef0123", Running: true},
	}}
	in.Data = testData()
	in.Data.KEV["CVE-2099-0302"] = store.KEVEntry{CVE: "CVE-2099-0302", DateAdded: "2026-11-01"}
	at := func(scope int64, adv, urgency string) store.Finding {
		f := finding(scope*1000+int64(len(in.Findings)), "id-a", "curl", adv, store.FindingAffected, store.Usage{})
		f.Scope, f.Ecosystem, f.Urgency = scope, "Ubuntu:20.04", urgency
		f.Reasons = []string{"fix only via Ubuntu Pro (ESM): not in the public images; only an image built with Ubuntu Pro attached has it"}
		return f
	}
	add := func(scope int64, advs ...string) {
		for _, adv := range advs {
			in.Findings = append(in.Findings, at(scope, adv, "medium"))
		}
	}
	add(1, "CVE-2099-0301", "CVE-2099-0302", "CVE-2099-0303")
	add(2, "CVE-2099-0301")
	add(4, "CVE-2099-0301")
	noFix := finding(9999, "id-a", "zlib", "CVE-2099-0002", store.FindingAffected, store.Usage{})
	noFix.Scope, noFix.Ecosystem = 2, "Ubuntu:20.04"
	in.Findings = append(in.Findings, noFix)

	as := byKey(Build(in))
	a, ok := as["image-rebuild:ubuntu-pro:ubuntu:20.04"]
	if !ok {
		t.Fatalf("no ubuntu-pro action: %v", slices.Collect(maps.Keys(as)))
	}
	if a.Kind != store.ActionImageRebuild || a.Variant != store.ImageUbuntuPro || a.Priority != P0 ||
		a.Title != "Rebuild ubuntu:20.04 with Ubuntu Pro or on a newer base release · 2 containers on a" ||
		a.Effect != "closes 3 CVEs, 1 known exploited · 1 of 3 containers updated" || a.Closes != 3 ||
		!slices.Equal(a.NotClosed, []string{"up to 1 advisory per container: no fix in Ubuntu yet"}) {
		t.Errorf("ubuntu-pro action: %+v", a)
	}
	wantReasons := []string{
		"in CISA KEV since 2026-11-01 (1 of 2 containers)",
		"fix only in Ubuntu Pro (ESM), in no public image, so pulling does not help: build your own image from it with Ubuntu Pro attached while it builds (keep the token out of the image)",
		"or move to the base release Ubuntu 22.04 (standard security maintenance until 2027-06-01 per endoflife.date): 1 of 3 fixed in its standard archive, 1 without a fix there (none yet, or only in Ubuntu Pro; in CISA KEV: 1), 1 unknown (Canonical's data does not list it for 22.04 under the same source package)",
		"or move to the base release Ubuntu 24.04 (standard security maintenance until 2029-05-31 per endoflife.date): 2 of 3 fixed in its standard archive, 1 without a fix there (none yet, or only in Ubuntu Pro)",
		"upstream image (not in images.own)",
		"1 of 3 running containers of ubuntu:20.04 updated: their packages, read from the running container, have none of these fixes pending; the action closes when every container is",
	}
	if !slices.Equal(a.Reasons, wantReasons) {
		t.Errorf("reasons:\n got %q\nwant %q", a.Reasons, wantReasons)
	}
	wantTargets := []store.ActionTarget{
		{HostID: "id-a", Container: "web", Priority: P0, Findings: []int64{1000, 1001, 1002},
			Detail: []string{"digest sha256:d5792f71a949", "curl (Ubuntu 20.04): 3 CVEs fixed only in Ubuntu Pro"}},
		{HostID: "id-a", Container: "api", Priority: P2, Findings: []int64{2003},
			Detail: []string{"digest sha256:d5792f71a949", "curl (Ubuntu 20.04): 1 CVE fixed only in Ubuntu Pro"}},
	}
	if !reflect.DeepEqual(a.Targets, wantTargets) {
		t.Errorf("targets:\n got %+v\nwant %+v", a.Targets, wantTargets)
	}
	if _, ok := as["image-refresh:ubuntu:20.04"]; ok {
		t.Error("an image-refresh without a public fix")
	}
	// An own image: rebuild it with Ubuntu Pro attached.
	if s := as["image-rebuild:ubuntu-pro:shop"]; s.Title != "Rebuild shop with Ubuntu Pro or on a newer base release · shop on a" ||
		s.Reasons[1] != "fix only in Ubuntu Pro (ESM), in no public image: rebuild the image with Ubuntu Pro attached while it builds (keep the token out of the image), then redeploy; the next scan shows the result" {
		t.Errorf("own image: %+v", s)
	}

	// No newer release has a fix in its standard archive: only the rebuild
	// with Ubuntu Pro in the title.
	none := NewUbuntuReleases(m, ubuntuEOL, store.FeedState{Gen: 1, LastSuccess: now}, 0, []string{"20.04", "22.04", "24.04"}, proRows[:3], now)
	in.Ubuntu = &none
	if a := byKey(Build(in))["image-rebuild:ubuntu-pro:ubuntu:20.04"]; a.Title != "Rebuild ubuntu:20.04 with Ubuntu Pro · 2 containers on a" ||
		a.Reasons[2] != "or move to the base release Ubuntu 22.04 (standard security maintenance until 2027-06-01 per endoflife.date): 0 of 3 fixed in its standard archive, 3 unknown (Canonical's data does not list them for 22.04 under the same source package; in CISA KEV: 1)" {
		t.Errorf("no newer release with the fixes: %+v", a)
	}
	// Support unknown: the releases are not named.
	in.Ubuntu = &UbuntuReleases{Unknown: "no endoflife.date data yet: which releases have standard support is unknown"}
	if a := byKey(Build(in))["image-rebuild:ubuntu-pro:ubuntu:20.04"]; a.Title != "Rebuild ubuntu:20.04 with Ubuntu Pro · 2 containers on a" ||
		a.Reasons[2] != "newer base releases not named: no endoflife.date data yet: which releases have standard support is unknown" {
		t.Errorf("support unknown: %+v", a)
	}
	// The newest release: none newer.
	in.Ubuntu = &u
	for i := range in.Findings {
		in.Findings[i].Ecosystem = "Ubuntu:24.04"
	}
	if a := byKey(Build(in))["image-rebuild:ubuntu-pro:ubuntu:20.04"]; a.Reasons[2] != "no newer Ubuntu LTS release than 24.04 with standard security maintenance per endoflife.date" {
		t.Errorf("newest release: %q", a.Reasons)
	}
}

// Of the fixes a newer release does not have, those in CISA KEV and on
// the watchlist are counted (level 2); the evidence of each finding says
// what each newer release has (level 3, ADR 0014).
func TestUbuntuProNotable(t *testing.T) {
	m, err := feeds.LoadEOLMap()
	if err != nil {
		t.Fatal(err)
	}
	u := NewUbuntuReleases(m, ubuntuEOL, store.FeedState{Gen: 1, LastSuccess: now}, 0, []string{"20.04", "22.04", "24.04"}, proRows, now)
	advs := map[string][]string{"CVE-2099-0301": {"curl"}, "CVE-2099-0302": {"curl"}, "CVE-2099-0303": {"curl"}}
	flags := func(adv string) (kev, watched bool) {
		return adv == "CVE-2099-0303", adv != "CVE-2099-0301"
	}
	lines, helps := u.newerReleases("20.04", advs, flags)
	want := []string{
		"or move to the base release Ubuntu 22.04 (standard security maintenance until 2027-06-01 per endoflife.date): 1 of 3 fixed in its standard archive, 1 without a fix there (none yet, or only in Ubuntu Pro; on the watchlist: 1), 1 unknown (Canonical's data does not list it for 22.04 under the same source package; in CISA KEV: 1, on the watchlist: 1)",
		"or move to the base release Ubuntu 24.04 (standard security maintenance until 2029-05-31 per endoflife.date): 2 of 3 fixed in its standard archive, 1 without a fix there (none yet, or only in Ubuntu Pro; in CISA KEV: 1, on the watchlist: 1)",
	}
	if !helps || !slices.Equal(lines, want) {
		t.Errorf("lines (helps %v):\n got %q\nwant %q", helps, lines, want)
	}
	// A fixed one is not counted, whatever its flags.
	if lines, _ := u.newerReleases("20.04", advs, func(string) (bool, bool) { return true, true }); !strings.HasSuffix(lines[1],
		"2 of 3 fixed in its standard archive, 1 without a fix there (none yet, or only in Ubuntu Pro; in CISA KEV: 1, on the watchlist: 1)") {
		t.Errorf("fixed ones counted: %q", lines[1])
	}

	for _, c := range []struct {
		adv  string
		want []string
	}{
		{"CVE-2099-0301", []string{
			"base release Ubuntu 22.04 (standard security maintenance until 2027-06-01 per endoflife.date): fixed in its standard archive",
			"base release Ubuntu 24.04 (standard security maintenance until 2029-05-31 per endoflife.date): fixed in its standard archive"}},
		{"CVE-2099-0303", []string{
			"base release Ubuntu 22.04 (standard security maintenance until 2027-06-01 per endoflife.date): unknown: Canonical's data does not list it for 22.04 under curl",
			"base release Ubuntu 24.04 (standard security maintenance until 2029-05-31 per endoflife.date): no fix in its standard archive (none yet, or only in Ubuntu Pro)"}},
	} {
		if got := u.Evidence("20.04", c.adv, "curl"); !slices.Equal(got, c.want) {
			t.Errorf("evidence of %s:\n got %q\nwant %q", c.adv, got, c.want)
		}
	}
	if got := u.Evidence("24.04", "CVE-2099-0303", "curl"); !slices.Equal(got,
		[]string{"no newer Ubuntu LTS release than 24.04 with standard security maintenance per endoflife.date"}) {
		t.Errorf("evidence on the newest release: %q", got)
	}
	stale := UbuntuReleases{Unknown: "no endoflife.date data yet: which releases have standard support is unknown"}
	if got := stale.Evidence("20.04", "CVE-2099-0303", "curl"); !slices.Equal(got,
		[]string{"newer base releases not named: no endoflife.date data yet: which releases have standard support is unknown"}) {
		t.Errorf("evidence without support data: %q", got)
	}
}

// Pulling brought no fix: a target of an image-refresh that runs another
// image than when the open action listed it, with fixes still pending,
// gets a detail line, and the action says to rebuild or wait; the line
// stays while the digest stays. Every target so: the title says it too.
func TestImageRefreshNoFixPulled(t *testing.T) {
	newer := []string{"nginx@sha256:2222222222222222222222222222222222222222222222222222222222222222"}
	in := Input{Now: now, Hosts: map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}}, Containers: map[int64]ContainerInfo{
		1: {HostID: "id-a", Name: "web", Image: "nginx:1.27", RepoDigests: newer, Running: true},
		2: {HostID: "id-a", Name: "proxy", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: true},
	}}
	in.Data = testData()
	for _, scope := range []int64{1, 2} {
		f := finding(scope, "id-a", "openssl", "CVE-2099-0033", store.FindingFixPublished, store.Usage{})
		f.Scope = scope
		in.Findings = append(in.Findings, f)
	}
	key := "image-refresh:nginx:1.27"
	old := "digest sha256:d5792f71a949"
	in.Previous = map[string]PreviousTarget{"id-a/web": {Key: key, Digest: old}, "id-a/proxy": {Key: key, Digest: old}}
	a := byKey(Build(in))[key]
	line := recreatedPrefix + "digest sha256:222222222222 (was " + old + ")"
	if a.Title != "Pull and recreate nginx:1.27 · 2 containers on a" || !slices.Contains(a.Targets[1].Detail, line) ||
		slices.Contains(a.Targets[0].Detail, line) ||
		!slices.Contains(a.Reasons, "fixed in Debian, but pulling brought no fix: 1 of 2 containers were recreated from another image and still have fixes pending, so the registry's image has no fix yet: rebuild it on a freshly pulled base image, or wait for the upstream image") {
		t.Errorf("one of two recreated: %+v", a)
	}
	// The next recompute: the line stays while the digest does.
	in.Previous = PreviousTargets([]store.Action{a})
	if a := byKey(Build(in))[key]; !slices.Contains(a.Targets[1].Detail, line) {
		t.Errorf("hint not kept: %+v", a.Targets)
	}
	// Both recreated: rebuild or wait, in the title.
	in.Containers[2] = ContainerInfo{HostID: "id-a", Name: "proxy", Image: "nginx:1.27", RepoDigests: newer, Running: true}
	a = byKey(Build(in))[key]
	if a.Title != "Rebuild nginx:1.27 or wait for upstream · 2 containers on a" ||
		a.Reasons[1] != "fixed in Debian, but pulling brought no fix: its containers were recreated from another image and still have fixes pending, so the registry's image has no fix yet: rebuild it on a freshly pulled base image, or wait for the upstream image" {
		t.Errorf("both recreated: %+v", a)
	}
	// Another action's target, or no previous digest: nothing said.
	in.Previous = map[string]PreviousTarget{"id-a/web": {Key: "image-refresh:nginx:1.25", Digest: old}, "id-a/proxy": {Key: key}}
	if a := byKey(Build(in))[key]; a.Title != "Pull and recreate nginx:1.27 · 2 containers on a" || len(a.Targets[0].Detail) != 2 {
		t.Errorf("not recreated: %+v", a)
	}
}

// End to end: an Ubuntu 20.04 container whose curl has fixes only Ubuntu
// Pro has and one public fix, matched with Canonical's data, makes an
// image-refresh and an image-rebuild of variant ubuntu-pro naming the
// newer releases from the stored data; recreated from another image with
// the fixes still pending, the image-refresh says that pulling brought no
// fix, and keeps saying it on the next recompute.
func TestUbuntuProEndToEnd(t *testing.T) {
	e := newE2E(t)
	ctx := t.Context()
	e.a.o.Policy.StaleAfter[feeds.EOLFeed] = 72 * time.Hour
	e.feed(match.TrackerFeed, func(gen int64) error {
		return e.st.InsertDebianAdvisories(ctx, gen, []store.DebianAdvisory{{Release: "bookworm", Source: "openssl",
			Advisory: "CVE-2099-0042", Status: "resolved", FixedVersion: "3.0.23-1~deb12u1", Urgency: "medium"}})
	}, 1, "")
	public := store.UbuntuAdvisory{Release: "20.04", Source: "curl", Advisory: "CVE-2099-0304", FixedVersion: "7.68.0-1ubuntu2.25",
		Priority: "medium"}
	e.feed(feeds.UbuntuFeed, func(gen int64) error {
		return e.st.InsertUbuntuAdvisories(ctx, gen, append(slices.Clone(proRows), public))
	}, int64(len(proRows)+1), "")
	e.feed(feeds.EOLFeed, func(gen int64) error { return e.st.InsertEOLReleases(ctx, gen, ubuntuEOL) }, int64(len(ubuntuEOL)), "")
	focal := &model.OSRelease{ID: "ubuntu", VersionID: "20.04", VersionCodename: "focal"}
	curl := model.Package{Name: "curl", Arch: "amd64", Version: "7.68.0-1ubuntu2.24", SourceName: "curl", SourceVersion: "7.68.0-1ubuntu2.24",
		Status: "installed", Want: "install"}
	app := func(id, digest string) model.Container {
		return model.Container{ID: id, Name: "app", Runtime: "docker", Image: "ubuntu:20.04", ImageID: "sha256:" + strings.Repeat(id, 32),
			RepoDigests: []string{"ubuntu@sha256:" + strings.Repeat(digest, 64)}, State: "running",
			Inventory: &model.ContainerInventory{Status: model.StatusOK, OS: focal, Packages: []model.Package{curl}}}
	}
	web := e.host("web-01")
	e.containers = []model.Container{app("c1", "1")}
	e.scan(web, "3.0.23-1~deb12u1", nil)
	e.recompute()
	as := e.actions()
	pro, refresh := as["image-rebuild:ubuntu-pro:ubuntu:20.04"], as["image-refresh:ubuntu:20.04"]
	if pro.Variant != store.ImageUbuntuPro || pro.Closes != 3 || pro.Title != "Rebuild ubuntu:20.04 with Ubuntu Pro or on a newer base release · app on web-01" ||
		!slices.Contains(pro.Reasons, "or move to the base release Ubuntu 24.04 (standard security maintenance until 2029-05-31 per endoflife.date): 2 of 3 fixed in its standard archive, 1 without a fix there (none yet, or only in Ubuntu Pro)") {
		t.Errorf("ubuntu-pro: %+v", pro)
	}
	if refresh.Closes != 1 || refresh.Title != "Pull and recreate ubuntu:20.04 · app on web-01" {
		t.Errorf("image-refresh: %+v", refresh)
	}

	// Recreated from a newer pull, curl still the same.
	e.containers = []model.Container{app("c2", "2")}
	e.scan(web, "3.0.23-1~deb12u1", nil)
	e.recompute()
	want := "Rebuild ubuntu:20.04 or wait for upstream · app on web-01"
	if r := e.actions()["image-refresh:ubuntu:20.04"]; r.Title != want ||
		!slices.Contains(r.Targets[0].Detail, recreatedPrefix+"digest sha256:222222222222 (was digest sha256:111111111111)") {
		t.Errorf("recreated: %+v", r)
	}
	e.recompute()
	if r := e.actions()["image-refresh:ubuntu:20.04"]; r.Title != want {
		t.Errorf("recreated, next recompute: %+v", r)
	}
}
