package actions

import (
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// An image is own when images.own names it or when it has no repository
// digest (built locally); every other is upstream. Upstream images are
// keyed by repository and tag (Docker Hub's implicit parts dropped, an
// untagged one is :latest), own ones by repository.
func TestImageOf(t *testing.T) {
	r := NewImageRules([]string{"registry.example/*", "ghcr.io/org/app"})
	for _, tc := range []struct {
		c    ContainerInfo
		want image
	}{
		{ContainerInfo{Image: "docker.io/library/nginx:1.27", RepoDigests: pulled("nginx")},
			image{kind: "image-refresh", key: "image-refresh:nginx:1.27", name: "nginx:1.27", origin: "upstream image (not in images.own)"}},
		{ContainerInfo{Image: "redis", RepoDigests: pulled("redis")},
			image{kind: "image-refresh", key: "image-refresh:redis:latest", name: "redis:latest", origin: "upstream image (not in images.own)"}},
		{ContainerInfo{Image: "nginx@sha256:d5792f71", RepoDigests: pulled("nginx")},
			image{kind: "image-refresh", key: "image-refresh:nginx@sha256:d5792f71", name: "nginx@sha256:d5792f71",
				origin: "upstream image (not in images.own)", pinned: true}},
		{ContainerInfo{Image: "registry.example/shop/api:3.1", RepoDigests: pulled("registry.example/shop/api")},
			image{kind: "image-rebuild", key: "image-rebuild:registry.example/shop/api", name: "registry.example/shop/api",
				origin: "own image: matches images.own registry.example/*"}},
		{ContainerInfo{Image: "ghcr.io/org/app:2", RepoDigests: pulled("ghcr.io/org/app")},
			image{kind: "image-rebuild", key: "image-rebuild:ghcr.io/org/app", name: "ghcr.io/org/app",
				origin: "own image: matches images.own ghcr.io/org/app"}},
		{ContainerInfo{Image: "shop-web", ImageID: "sha256:0123456789abcdef0123"},
			image{kind: "image-rebuild", key: "image-rebuild:shop-web", name: "shop-web", origin: "own image: built locally (no repository digest)"}},
	} {
		if got := r.imageOf(tc.c); got != tc.want {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.c.Image, got, tc.want)
		}
	}
}

// A container's priority: KEV P0 (P1 when the distribution rates it
// unimportant), watched at least P1, unimportant P3, otherwise P2. EPSS
// never raises it: the use of a package in a container is not recorded.
func TestRateContainer(t *testing.T) {
	d := testData()
	d.KEV["CVE-2099-0667"] = store.KEVEntry{CVE: "CVE-2099-0667", DateAdded: "2026-05-01"}
	for _, tc := range []struct {
		adv, ecosystem, urgency, watch string
		p                              int
		basis, brief                   []string
		kev                            bool
	}{
		{"CVE-2099-0666", bookworm, "high", "", P0, []string{"in CISA KEV since 2026-03-01, known ransomware use"}, nil, true},
		{"CVE-2099-0667", "Ubuntu:24.04", "negligible", "", P1, []string{"in CISA KEV since 2026-05-01", KEVNegligibleBasis}, nil, true},
		{"CVE-2099-0062", bookworm, "medium", "", P2,
			[]string{"EPSS 0.62 (2026-12-07), no alert in a container (use not recorded)", "Debian urgency: medium"}, nil, false},
		{"CVE-2099-0033", bookworm, "unimportant", "", P3, []string{"EPSS 0.33 (2026-12-07)", "Debian urgency: unimportant (capped at P3)"}, nil, false},
		{"CVE-2099-0002", bookworm, "low", "on the watchlist: image php:*", P1,
			[]string{"EPSS 0.02 (2026-12-07)", "Debian urgency: low", "on the watchlist: image php:*"}, []string{"on the watchlist: image php:*"}, false},
	} {
		r := rateContainer(tc.adv, tc.ecosystem, tc.urgency, tc.watch, d)
		if r.p != tc.p || !reflect.DeepEqual(r.basis, tc.basis) || !reflect.DeepEqual(r.brief, tc.brief) || r.kev != tc.kev {
			t.Errorf("%s: P%d %q brief %q kev %v, want P%d %q brief %q kev %v", tc.adv, r.p, r.basis, r.brief, r.kev,
				tc.p, tc.basis, tc.brief, tc.kev)
		}
	}
}

// TestImageActions: one action per image across hosts, its targets the
// running containers with a fix in their distribution; refresh for
// upstream images, rebuild for own ones (images.own or built locally).
// Advisories without a fix in a public image are counted as not closed.
func TestImageActions(t *testing.T) {
	hosts := map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}, "id-b": {ID: "id-b", Name: "b"}}
	other := []string{"nginx@sha256:1111111111111111111111111111111111111111111111111111111111111111"}
	in := Input{Now: now, Hosts: hosts, Images: NewImageRules([]string{"registry.example/*"}), Containers: map[int64]ContainerInfo{
		1: {HostID: "id-a", Name: "web", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: true},
		2: {HostID: "id-b", Name: "proxy", Image: "docker.io/library/nginx:1.27", RepoDigests: other, Running: true},
		3: {HostID: "id-b", Name: "old", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: false},
		4: {HostID: "id-a", Name: "cache", Image: "redis:7", RepoDigests: pulled("redis"), Running: true},
		5: {HostID: "id-a", Name: "api", Image: "registry.example/shop/api:3.1", RepoDigests: pulled("registry.example/shop/api"), Running: true},
		6: {HostID: "id-b", Name: "worker", Image: "registry.example/shop/api:3.0", RepoDigests: pulled("registry.example/shop/api"), Running: true},
		7: {HostID: "id-a", Name: "shop-web-1", Image: "shop-web", ImageID: "sha256:0123456789abcdef0123", Running: true},
		8: {HostID: "id-gone", Name: "gone", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: true},
		9: {HostID: "id-a", Name: "nofix", Image: "nginx:1.25", RepoDigests: pulled("nginx"), Running: true},
		// nginx:1.27 already updated (no fix pending), not assessed, on a stopped host
		10: {HostID: "id-b", Name: "edge", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: true},
		11: {HostID: "id-a", Name: "blind", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: true, NotAssessed: "not collected"},
		12: {HostID: "id-gone", Name: "gone-2", Image: "nginx:1.27", RepoDigests: pulled("nginx"), Running: true},
	}}
	in.Data = testData()
	at := func(scope int64, host, src, adv, state string) store.Finding {
		f := finding(scope*100+int64(len(adv)+len(src)), host, src, adv, state, store.Usage{})
		f.Scope = scope
		return f
	}
	unconfirmed := at(5, "id-a", "curl", "CVE-2099-0042", store.FindingFixPublished)
	unconfirmed.Unconfirmed = "the package may be from another repository"
	in.Findings = []store.Finding{
		at(1, "id-a", "openssl", "CVE-2099-0666", store.FindingFixPublished), // KEV
		at(1, "id-a", "zlib", "CVE-2099-0002", store.FindingAffected),
		at(2, "id-b", "openssl", "CVE-2099-0666", store.FindingFixPublished),
		at(3, "id-b", "openssl", "CVE-2099-0666", store.FindingFixPublished), // stopped
		at(8, "id-gone", "openssl", "CVE-2099-0666", store.FindingFixPublished),
		at(4, "id-a", "redis", "CVE-2099-0062", store.FindingFixPublished), // EPSS 0.62: P2 in a container
		at(5, "id-a", "openssl", "CVE-2099-0033", store.FindingFixPublished),
		unconfirmed,
		at(6, "id-b", "openssl", "CVE-2099-0033", store.FindingFixPublished),
		at(7, "id-a", "openssl", "CVE-2099-0033", store.FindingFixPublished),
		at(9, "id-a", "openssl", "CVE-2099-0001", store.FindingAffected),                 // no fix: no action
		at(10, "id-b", "openssl", "CVE-2099-0001", store.FindingAffected),                // updated: only what has no fix
		finding(1, "id-a", "openssl", "CVE-2099-0666", store.FindingFixAvailable, inUse), // the host's own
	}
	got := map[string]store.Action{}
	for _, a := range Build(in) {
		if a.Kind == store.ActionImageRefresh || a.Kind == store.ActionImageRebuild {
			got[a.Key] = a
		}
	}
	keys := slices.Sorted(func(yield func(string) bool) {
		for k := range got {
			if !yield(k) {
				return
			}
		}
	})
	if want := []string{"image-rebuild:registry.example/shop/api", "image-rebuild:shop-web", "image-refresh:nginx:1.27",
		"image-refresh:redis:7"}; !slices.Equal(keys, want) {
		t.Fatalf("image actions %q, want %q", keys, want)
	}

	nginx := got["image-refresh:nginx:1.27"]
	if nginx.Priority != P0 || nginx.Title != "Pull and recreate nginx:1.27 · 2 containers on 2 hosts" ||
		nginx.Effect != "closes 1 CVE, 1 known exploited · 1 of 3 containers updated" || nginx.Closes != 1 ||
		!slices.Equal(nginx.NotClosed, []string{"up to 1 advisory per container: no fix in Debian yet"}) {
		t.Errorf("nginx: %+v", nginx)
	}
	wantReasons := []string{
		"in CISA KEV since 2026-03-01, known ransomware use (2 of 2 containers)",
		"fixed in Debian: pull the image again and recreate the containers (container packages are not upgraded in place); whether the registry has a newer image is not checked yet",
		"upstream image (not in images.own)",
		"1 of 3 running containers of nginx:1.27 updated: their packages, read from the running container, have none of these fixes pending; the action closes when every container is",
		"1 running container of nginx:1.27 not assessed (packages not read or not matched): whether it needs it is unknown",
		"its containers run 2 digests of nginx:1.27 (local image data)",
	}
	if !slices.Equal(nginx.Reasons, wantReasons) {
		t.Errorf("nginx reasons:\n got %q\nwant %q", nginx.Reasons, wantReasons)
	}
	wantTargets := []store.ActionTarget{
		{HostID: "id-a", Container: "web", Priority: P0, Findings: []int64{120},
			Detail: []string{"digest sha256:d5792f71a949", "openssl (Debian bookworm): 1 CVE fixed"}},
		{HostID: "id-b", Container: "proxy", Priority: P0, Findings: []int64{220},
			Detail: []string{"digest sha256:111111111111", "openssl (Debian bookworm): 1 CVE fixed"}},
	}
	if !reflect.DeepEqual(nginx.Targets, wantTargets) {
		t.Errorf("nginx targets:\n got %+v\nwant %+v", nginx.Targets, wantTargets)
	}

	if r := got["image-refresh:redis:7"]; r.Priority != P2 || r.Title != "Pull and recreate redis:7 · cache on a" || r.Effect != "closes 1 CVE" ||
		r.Reasons[0] != "EPSS 0.62 (2026-12-07), no alert in a container (use not recorded); Debian urgency: medium" {
		t.Errorf("redis: %+v", r)
	}
	api := got["image-rebuild:registry.example/shop/api"]
	if api.Priority != P2 || api.Title != "Rebuild registry.example/shop/api · 2 containers on 2 hosts" ||
		!slices.Contains(api.Reasons, "own image: matches images.own registry.example/*") ||
		!slices.Contains(api.Reasons, "fixed in Debian: rebuild the image on a freshly pulled base image with the packages upgraded, then redeploy; the next scan shows the result") {
		t.Errorf("own image, two tags: %+v", api)
	}
	if web := got["image-rebuild:shop-web"]; web.Title != "Rebuild shop-web · shop-web-1 on a" ||
		!slices.Contains(web.Reasons, "own image: built locally (no repository digest)") || web.Targets[0].Detail[0] != "image ID sha256:0123456789ab" {
		t.Errorf("built locally: %+v", web)
	}
	// The host's own finding is still a package-upgrade.
	if a, ok := byKey(Build(in))["package-upgrade:Debian:bookworm:openssl"]; !ok || len(a.Targets) != 1 || a.Targets[0].Container != "" {
		t.Errorf("host package-upgrade: %+v", a)
	}

	// Progress: once web runs an image with the fix (its packages, read
	// from the running container, no longer have it), proxy is the only
	// target; once proxy does too, no target is left and the action closes.
	fixedIn := func(scopes ...int64) []store.Finding {
		return slices.DeleteFunc(slices.Clone(in.Findings), func(f store.Finding) bool {
			return slices.Contains(scopes, f.Scope) && f.Advisory == "CVE-2099-0666"
		})
	}
	all := in.Findings
	in.Findings = fixedIn(1)
	if a := byKey(Build(in))["image-refresh:nginx:1.27"]; a.Title != "Pull and recreate nginx:1.27 · proxy on b" ||
		a.Effect != "closes 1 CVE, 1 known exploited · 2 of 3 containers updated" {
		t.Errorf("one of two updated: %+v", a)
	}
	in.Findings = fixedIn(1, 2)
	if a, ok := byKey(Build(in))["image-refresh:nginx:1.27"]; ok {
		t.Errorf("every container updated: still open %+v", a)
	}
	in.Findings = all
}

// The evidence of a container finding is rated with the container rules,
// an image entry of the watchlist included.
func TestExplainContainer(t *testing.T) {
	d := testData()
	d.Watch = NewWatchlist([]store.WatchEntry{{ID: 1, Kind: store.WatchImage, Value: "php:*"}})
	f := finding(1, "id-a", "php8.2", "CVE-2099-0062", store.FindingFixPublished, store.Usage{})
	f.Scope = 2
	p, basis := ExplainContainer(f, d, ContainerInfo{HostID: "id-a", Name: "app", Image: "php:8.2-apache", Running: true})
	want := []string{"EPSS 0.62 (2026-12-07), no alert in a container (use not recorded)", "Debian urgency: medium", "on the watchlist: image php:*",
		"in a container: the use of its packages is not recorded"}
	if p != P1 || !slices.Equal(basis, want) {
		t.Errorf("P%d %q, want P1 %q", p, basis, want)
	}
}

// BenchmarkImageActions: 1,000 hosts with 5 running containers each (the
// internal target, CLAUDE.md), 300 open advisories per container in 60
// source packages, a third fixed, from 50 images. It reports the memory
// the parts keep between recomputes (parts-MiB) and times one pass that
// makes the image actions and container alerts from them.
func BenchmarkImageActions(b *testing.B) {
	in := Input{Now: now, Hosts: map[string]store.Host{}, Containers: map[int64]ContainerInfo{}, Data: testData()}
	in.Data.intern = newInterner()
	for h := range 1000 {
		id := fmt.Sprintf("id-%04d", h)
		in.Hosts[id] = store.Host{ID: id, Name: fmt.Sprintf("h%04d", h)}
		for c := range 5 {
			scope := int64(h*5 + c + 1)
			img := fmt.Sprintf("app%02d:1", scope%50)
			in.Containers[scope] = ContainerInfo{HostID: id, Name: fmt.Sprintf("c%d", c), Image: img, RepoDigests: pulled(img), Running: true}
		}
	}
	causes := Causes{Fix: testCause, Unconfirmed: testCause}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	parts := map[store.Group]*part{}
	var id int64
	for g := range 60 {
		grp := store.Group{Ecosystem: bookworm, Source: fmt.Sprintf("src%02d", g)}
		p := newPart()
		parts[grp] = p
		for scope := int64(1); scope <= 5000; scope++ {
			for a := range 5 {
				id++
				state := store.FindingAffected
				if a < 2 && (g+a)%3 != 0 {
					state = store.FindingFixPublished
				}
				f := store.Finding{ID: id, HostID: in.Containers[scope].HostID, Scope: scope, Ecosystem: bookworm, Source: grp.Source,
					Advisory: fmt.Sprintf("CVE-2099-%02d%02d%d", scope%50, g, a), State: state, Urgency: "medium"}
				p.add(in, f, causes)
			}
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	for b.Loop() {
		if as := imageActions(in, parts); len(as) != 50 {
			b.Fatalf("%d image actions", len(as))
		}
		containerAlerts(in, parts)
	}
	b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "parts-MiB")
}
