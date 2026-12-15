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
			Why: []string{"on the watchlist: package php8.2",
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
