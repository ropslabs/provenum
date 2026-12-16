package match

import (
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Pending updates are what apt upgrade installs: a newer version in a list
// apt upgrades to by default, whatever the findings (ADR 0015).
func TestPendingUpdates(t *testing.T) {
	lists := []model.AptList{
		{ID: "main", Codename: "bookworm"},
		{ID: "security", Codename: "bookworm-security"},
		{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, ButAutomaticUpgrades: true},
		{ID: "experimental", Codename: "rc-buggy", NotAutomatic: true},
		{ID: "broken", Codename: "bookworm-updates", Error: "zstd not supported"},
	}
	v := func(version string, lists ...string) model.AvailableVersion {
		return model.AvailableVersion{Version: version, Lists: lists}
	}
	apt := NewApt(lists, []model.AvailablePackage{
		available("libssl3", "amd64", v("3.0.23-1~deb12u1", "security"), v("3.0.22-1~deb12u2", "main")),
		available("vim", "amd64", v("2:9.0.1378-2", "main")), // as installed
		available("curl", "amd64", v("8.0.0-1", "experimental"), v("7.88.1-10+deb12u5", "main")),
		// Installed version in no list: priority 100, as backports; apt
		// takes the higher version.
		available("tzdata", "all", v("2026a-1~bpo12+1", "backports")),
		// Installed from bookworm (priority 500): backports (100) is no
		// candidate (the Hetzner Debian 12 image enables bookworm-backports).
		available("btrfs-progs", "amd64", v("6.14-1~bpo12+1", "backports"), v("6.2-1+deb12u2", "main")),
		// Installed from backports: upgraded from there.
		available("e2fsprogs", "amd64", v("1.47.3-1~bpo12+1", "backports"), v("1.47.2-3~bpo12+1", "backports"), v("1.47.0-2+b2", "main")),
		available("linux-image-amd64", "amd64", v("6.1.192-3", "security")),
		available("zlib1g", "amd64", v("1:1.2.13.dfsg-1", "main")), // older than installed
		available("nginx", "amd64", v("1.22.1-9+deb12u4", "broken")),
	})
	components := []store.Component{
		deb("vim", "amd64", "2:9.0.1378-2", "vim", "2:9.0.1378-2"),
		deb("libssl3", "amd64", "3.0.22-1~deb12u2", "openssl", "3.0.22-1~deb12u2"),
		deb("curl", "amd64", "7.88.1-10+deb12u5", "curl", "7.88.1-10+deb12u5"),
		deb("tzdata", "all", "2025b-0+deb12u1", "tzdata", "2025b-0+deb12u1"),
		deb("btrfs-progs", "amd64", "6.2-1+deb12u2", "btrfs-progs", "6.2-1+deb12u2"),
		deb("e2fsprogs", "amd64", "1.47.2-3~bpo12+1", "e2fsprogs", "1.47.2-3~bpo12+1"),
		deb("linux-image-amd64", "amd64", "6.1.180-1", "linux-signed-amd64", "6.1.180+1"),
		deb("zlib1g", "amd64", "1:1.2.13.dfsg-1+deb12u1", "zlib", "1:1.2.13.dfsg-1+deb12u1"),
		deb("nginx", "amd64", "1.22.1-9+deb12u3", "nginx", "1.22.1-9+deb12u3"),
	}
	removed := deb("libfoo1", "amd64", "1.0", "foo", "1.0")
	removed.Status = "config-files"
	components = append(components, removed)

	got := PendingUpdates(components, apt)
	want := []store.PendingUpdate{
		{Name: "e2fsprogs", Arch: "amd64", Installed: "1.47.2-3~bpo12+1", Candidate: "1.47.3-1~bpo12+1", Source: "e2fsprogs"},
		{Name: "libssl3", Arch: "amd64", Installed: "3.0.22-1~deb12u2", Candidate: "3.0.23-1~deb12u1", Source: "openssl"},
		{Name: "linux-image-amd64", Arch: "amd64", Installed: "6.1.180-1", Candidate: "6.1.192-3", Source: "linux-signed-amd64"},
		{Name: "tzdata", Arch: "all", Installed: "2025b-0+deb12u1", Candidate: "2026a-1~bpo12+1", Source: "tzdata"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%+v\nwant\n%+v", got, want)
	}

	usage := Usage{procKnown: true, inUse: map[string][]string{"libssl3": {"nginx.service", "ssh.service"}, "vim": {"vim"}}}
	u := hostUpdates(components, DebianInput{Apt: apt, Usage: usage})
	wantU := store.HostUpdates{Packages: 4, Incomplete: "1 package list could not be read (zstd not supported)",
		Restart: []string{"nginx.service", "ssh.service"}, Reboot: true}
	if !sameJSON(*u, wantU) {
		t.Errorf("host updates %+v, want %+v", *u, wantU)
	}
	if u := hostUpdates(components, DebianInput{Apt: apt, Usage: usageUnknown()}); u.RestartUnknown != useProcmapsMissing || u.Restart != nil {
		t.Errorf("use unknown: %+v", *u)
	}
	// Unknown is not "up to date" (principle 8).
	if u := hostUpdates(components, DebianInput{AptUnknown: AptUnknown}); u.Unknown != AptUnknown || u.Packages != 0 {
		t.Errorf("apt unknown: %+v", *u)
	}
	if PendingUpdates(components, nil) != nil {
		t.Error("nil apt")
	}
}

// On the real Debian 12 fixture: every pending update is newer than what
// is installed, once per package.
func TestPendingUpdatesFixture(t *testing.T) {
	snap := fixtureSnapshot(t)
	got := PendingUpdates(fixtureComponents(snap), NewApt(snap.AptLists, snap.Available))
	seen := map[string]bool{}
	for _, p := range got {
		iv, _ := parseVersion(p.Installed)
		cv, ok := parseVersion(p.Candidate)
		if !ok || !less(iv, cv) || seen[p.Name+":"+p.Arch] {
			t.Errorf("%+v", p)
		}
		seen[p.Name+":"+p.Arch] = true
	}
	if len(got) == 0 {
		t.Error("the fixture has newer versions in its lists (zlib1g in bookworm-security)")
	}
}
