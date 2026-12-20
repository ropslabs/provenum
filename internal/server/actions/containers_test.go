package actions

import (
	"reflect"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// TestContainerAlerts: a running container with a finding in CISA KEV is a
// P0 alert, one with a watched finding P1, one alert per container; no
// alert for a stopped container, an unconfirmed finding, a KEV advisory
// Debian rates unimportant, an archived host or a finding that is neither.
// Container findings never count on the host's overview.
func TestContainerAlerts(t *testing.T) {
	hosts := map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}, "id-b": {ID: "id-b", Name: "b"}}
	in := Input{Now: now, Hosts: hosts, Containers: map[int64]ContainerInfo{
		1: {HostID: "id-a", Name: "web", Image: "nginx:1.27", Running: true},
		2: {HostID: "id-b", Name: "app", Image: "php:8.2-apache", Running: true},
		3: {HostID: "id-b", Name: "old", Image: "nginx:1.25", Running: false},
		4: {HostID: "id-gone", Name: "gone", Image: "nginx:1.27", Running: true},
		5: {HostID: "id-a", Name: "quiet", Image: "redis:7", Running: true},
	}}
	in.Data = testData()
	in.Data.Watch = NewWatchlist(watchEntries())
	in.Data.KEV["CVE-2099-0667"] = store.KEVEntry{CVE: "CVE-2099-0667"}
	in.Data.KEV["CVE-2099-0668"] = store.KEVEntry{CVE: "CVE-2099-0668"}

	at := func(scope int64, host, src, adv, state string) store.Finding {
		f := finding(scope*100, host, src, adv, state, notInUse)
		f.Scope = scope
		return f
	}
	unconfirmed := at(1, "id-a", "openssl", "CVE-2099-0668", store.FindingFixPublished)
	unconfirmed.Unconfirmed = "the package may be from another repository"
	minor := at(1, "id-a", "openssh", "CVE-2099-0667", store.FindingAffected)
	minor.Urgency = "unimportant"
	in.Findings = []store.Finding{
		// web: KEV, fixed in Debian, and a watched advisory without a fix.
		at(1, "id-a", "openssl", "CVE-2099-0666", store.FindingFixPublished),
		at(1, "id-a", "zlib", "CVE-2099-0002", store.FindingAffected),
		unconfirmed, minor,
		// app: watched package php8.2, fixed in Debian.
		at(2, "id-b", "php8.2", "CVE-2099-0001", store.FindingFixPublished),
		at(3, "id-b", "openssl", "CVE-2099-0666", store.FindingFixPublished), // stopped
		at(4, "id-gone", "openssl", "CVE-2099-0666", store.FindingFixPublished),
		at(5, "id-a", "redis", "CVE-2099-0033", store.FindingFixPublished), // neither KEV nor watched
	}
	o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})
	want := []ContainerAlert{
		{Priority: 0, HostID: "id-a", Host: "a", Container: "web", Image: "nginx:1.27",
			Title: "Pull or rebuild image nginx:1.27 · a",
			Why: []string{"1 CVE in CISA KEV (openssl)", "on the watchlist: CVE-2099-0002",
				"fixed in Debian for 1 of 2: pull or rebuild the image; no fix in Debian yet for 1"},
			Advisories: []string{"CVE-2099-0002", "CVE-2099-0666"}, KEV: 1, Fixed: 1,
			Sources: []string{"openssl (Debian bookworm)", "zlib (Debian bookworm)"}, Search: "openssl"},
		{Priority: 1, HostID: "id-b", Host: "b", Container: "app", Image: "php:8.2-apache",
			Title: "Pull or rebuild image php:8.2-apache · b",
			Why: []string{"on the watchlist: image php:*, package php8.2",
				"fixed in Debian: pull or rebuild the image (container packages are not upgraded in place)"},
			Advisories: []string{"CVE-2099-0001"}, Fixed: 1, Sources: []string{"php8.2 (Debian bookworm)"}, Search: "php8.2"},
	}
	if !reflect.DeepEqual(o.Containers, want) {
		t.Errorf("container alerts:\n got %+v\nwant %+v", o.Containers, want)
	}
	if len(o.KEV) != 0 || len(o.NoFix) != 0 || o.Unconfirmed.Findings != 0 || o.NotInstallable.Findings != 0 {
		t.Errorf("container findings counted for hosts: %+v", o)
	}
	if got := alertHosts([]string{"id-a", "id-c"}, o.Containers); got != 3 {
		t.Errorf("alert hosts = %d, want 3 (a with an action and a container alert, b, c)", got)
	}

	// Without a fix in Debian: mitigate, pulling does not help.
	in.Findings = []store.Finding{at(1, "id-a", "openssl", "CVE-2099-0666", store.FindingAffected)}
	o = Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})
	if len(o.Containers) != 1 || o.Containers[0].Title != "Mitigate in image nginx:1.27 · a: no fix in Debian yet" ||
		o.Containers[0].Why[1] != "no fix in Debian yet: pulling or rebuilding the image does not help" {
		t.Errorf("no fix: %+v", o.Containers)
	}
}

// TestUbuntuContainerAlerts: an Ubuntu container's alert names Ubuntu; a
// fix only Ubuntu Pro has is in no public image, so pulling or rebuilding
// is never what the alert says for it.
func TestUbuntuContainerAlerts(t *testing.T) {
	hosts := map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}}
	in := Input{Now: now, Hosts: hosts, Containers: map[int64]ContainerInfo{
		1: {HostID: "id-a", Name: "api", Image: "ubuntu:24.04", Running: true},
	}}
	in.Data = testData()
	in.Data.KEV["CVE-2099-0667"] = store.KEVEntry{CVE: "CVE-2099-0667"}
	in.Data.KEV["CVE-2099-0668"] = store.KEVEntry{CVE: "CVE-2099-0668"}
	at := func(src, adv, state string) store.Finding {
		f := finding(100, "id-a", src, adv, state, notInUse)
		f.Scope, f.Ecosystem = 1, "Ubuntu:24.04"
		return f
	}
	pro := at("curl", "CVE-2099-0667", store.FindingAffected)
	pro.Reasons = []string{"fix only via Ubuntu Pro (ESM): not in the public images; only an image built with Ubuntu Pro attached has it"}
	why := func(fs ...store.Finding) ContainerAlert {
		t.Helper()
		in.Findings = fs
		o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})
		if len(o.Containers) != 1 {
			t.Fatalf("alerts: %+v", o.Containers)
		}
		return o.Containers[0]
	}

	a := why(at("openssl", "CVE-2099-0666", store.FindingFixPublished))
	if a.Title != "Pull or rebuild image ubuntu:24.04 · a" || a.Why[1] != "fixed in Ubuntu: pull or rebuild the image (container packages are not upgraded in place)" ||
		!reflect.DeepEqual(a.Sources, []string{"openssl (Ubuntu 24.04)"}) {
		t.Errorf("fixed: %+v", a)
	}
	a = why(pro)
	if a.Title != "Mitigate in image ubuntu:24.04 · a: fix only in Ubuntu Pro" || a.Pro != 1 || a.Fixed != 0 ||
		a.Why[1] != "fix only in Ubuntu Pro (ESM): in no public image, so pulling or rebuilding does not help; an image built with Ubuntu Pro attached has it" {
		t.Errorf("Pro only: %+v", a)
	}
	a = why(at("openssl", "CVE-2099-0666", store.FindingFixPublished), pro, at("zlib", "CVE-2099-0668", store.FindingAffected))
	if a.Title != "Pull or rebuild image ubuntu:24.04 · a" ||
		a.Why[1] != "fixed in Ubuntu for 1 of 3: pull or rebuild the image; no fix in Ubuntu yet for 1, fix only in Ubuntu Pro (in no public image) for 1" {
		t.Errorf("mixed: %+v", a)
	}
	a = why(pro, at("zlib", "CVE-2099-0668", store.FindingAffected))
	if a.Title != "Mitigate in image ubuntu:24.04 · a: no fix in a public image" ||
		a.Why[1] != "no fix in Ubuntu yet for 1, fix only in Ubuntu Pro (in no public image) for 1: pulling or rebuilding the image does not help" {
		t.Errorf("no fix and Pro only: %+v", a)
	}
}

// TestWatchedImages: an image entry watches every open finding in the
// running containers of a matching image: a P1 container alert for the
// confirmed ones; the watchlist counts containers by state, stopped ones
// apart, and the image's containers not assessed with why. A package
// entry counts containers next to hosts.
func TestWatchedImages(t *testing.T) {
	hosts := map[string]store.Host{"id-a": {ID: "id-a", Name: "a"}, "id-b": {ID: "id-b", Name: "b"}}
	states := map[string]store.MatchState{"id-a": {HostID: "id-a", Status: store.MatchMatched},
		"id-b": {HostID: "id-b", Status: store.MatchMatched}}
	notDebian := "no vulnerability data for the container's OS yet"
	in := Input{Now: now, Hosts: hosts, States: states, Containers: map[int64]ContainerInfo{
		1: {HostID: "id-a", Name: "web", Image: "nginx:1.27", Running: true},
		2: {HostID: "id-b", Name: "app", Image: "docker.io/library/php:8.2-apache", Running: true},
		3: {HostID: "id-b", Name: "old", Image: "php:8.1-apache", Running: false},
		4: {HostID: "id-b", Name: "slim", Image: "php:8.2-alpine", Running: true, NotAssessed: notDebian},
		5: {HostID: "id-gone", Name: "gone", Image: "php:8.2-apache", Running: true},
	}}
	entries := []store.WatchEntry{{ID: 1, Kind: store.WatchImage, Value: "php:*"}, {ID: 2, Kind: store.WatchPackage, Value: "openssl"}}
	in.Data = testData()
	in.Data.Watch = NewWatchlist(entries)
	at := func(scope int64, host, src, adv, state string) store.Finding {
		f := finding(scope*100, host, src, adv, state, notInUse)
		f.Scope = scope
		return f
	}
	unconfirmed := at(2, "id-b", "openssl", "CVE-2099-0103", store.FindingFixPublished)
	unconfirmed.Unconfirmed = "the package may be from another repository"
	in.Findings = []store.Finding{
		at(2, "id-b", "php8.2", "CVE-2099-0101", store.FindingFixPublished),
		at(2, "id-b", "zlib", "CVE-2099-0102", store.FindingAffected),
		unconfirmed,
		at(3, "id-b", "php8.1", "CVE-2099-0104", store.FindingFixPublished), // stopped
		at(5, "id-gone", "php8.2", "CVE-2099-0101", store.FindingFixPublished),
		at(1, "id-a", "openssl", "CVE-2099-0105", store.FindingFixPublished),
		finding(1, "id-a", "openssl", "CVE-2099-0105", store.FindingFixAvailable, inUse),
	}
	o := Summarise(in, Causes{Fix: testCause, Unconfirmed: testCause})

	var titles [][]string
	for _, c := range o.Containers {
		titles = append(titles, append([]string{c.Title, c.Search}, c.Why...))
	}
	want := [][]string{
		{"Pull or rebuild image docker.io/library/php:8.2-apache · b", "php8.2", "on the watchlist: image php:*",
			"fixed in Debian for 1 of 2: pull or rebuild the image; no fix in Debian yet for 1"},
		{"Pull or rebuild image nginx:1.27 · a", "openssl", "on the watchlist: package openssl",
			"fixed in Debian: pull or rebuild the image (container packages are not upgraded in place)"},
	}
	if !reflect.DeepEqual(titles, want) {
		t.Errorf("container alerts:\n got %q\nwant %q", titles, want)
	}
	if o.Containers[0].Priority != 1 {
		t.Errorf("a watched image is P1: %+v", o.Containers[0])
	}

	wantItems := []WatchedItem{
		{Entry: entries[0], Containers: 1, ContainerFixed: 1, ContainerNoFix: 1, ContainerUnconfirmed: 1, ContainersStopped: 1,
			ImageContainers: 2, ImageNotAssessed: 1, NotAssessedWhy: []string{notDebian}, Advisories: 3,
			Sources: []string{"openssl (Debian bookworm)", "php8.2 (Debian bookworm)", "zlib (Debian bookworm)"}},
		{Entry: entries[1], Hosts: 1, Action: 1, Containers: 2, ContainerFixed: 1, ContainerUnconfirmed: 1, Advisories: 2,
			Sources: []string{"openssl (Debian bookworm)"}},
	}
	if !reflect.DeepEqual(o.Watched, wantItems) {
		t.Errorf("watched:\n got %+v\nwant %+v", o.Watched, wantItems)
	}
	if o.WatchUnmatched != 0 || o.WatchUnmatchedContainers != 1 {
		t.Errorf("unmatched: %d hosts, %d containers; want 0 and 1 (slim)", o.WatchUnmatched, o.WatchUnmatchedContainers)
	}
	if !o.Watched[0].WithoutAction() || !o.Watched[1].WithoutAction() {
		t.Error("WithoutAction: no fix in Debian and unconfirmed in a container have no alert that fixes them")
	}
}

// mostFixed: an image entry watches every finding, so the evidence is the
// source with the most advisories fixed in Debian.
func TestMostFixed(t *testing.T) {
	for _, tc := range []struct {
		fixed   map[string]int
		sources []string
		want    string
	}{
		{map[string]int{"tar": 1, "openssl": 9, "zlib": 9}, nil, "openssl"},
		{map[string]int{}, []string{"zlib (Debian bookworm)"}, "zlib"},
		{nil, nil, ""},
	} {
		if got := mostFixed(tc.fixed, tc.sources); got != tc.want {
			t.Errorf("mostFixed(%v, %v) = %q, want %q", tc.fixed, tc.sources, got, tc.want)
		}
	}
}
