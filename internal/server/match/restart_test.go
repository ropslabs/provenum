package match

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// stillLoaded are the procmaps groups of a host where cron.service and a
// login shell still map the replaced libssl.so.3, and a container maps its
// own libssl (not the host's package).
func stillLoaded() []model.ProcessGroup {
	deleted := []model.DeletedFile{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3:amd64"}}
	return []model.ProcessGroup{
		{Kind: model.WorkloadUnit, Unit: "cron.service", Processes: 1, PackageIndex: "ok",
			RestartNeeded: []model.RestartNeeded{{PID: 160, Comm: "cron", DeletedFiles: deleted}}},
		{Kind: model.WorkloadUnit, Unit: "nginx.service", Processes: 2, PackageIndex: "ok"},
		{Kind: model.WorkloadOther, Processes: 1, PackageIndex: "ok",
			RestartNeeded: []model.RestartNeeded{{PID: 900, Comm: "bash", DeletedFiles: deleted}}},
		{Kind: model.WorkloadContainer, ContainerID: ctID, Processes: 1, PackageIndex: "ok",
			RestartNeeded: []model.RestartNeeded{{PID: 2000, Comm: "nginx", DeletedFiles: deleted}}},
	}
}

const ctID = "e69d5f90d88cf6b3282cd42a52c3b78940b6ee16466e0ee90e0556628e434e29"

// ADR 0010: a library finding is remediated only when the fix is installed
// and no running process still maps deleted files of the source's
// packages. Until then it stays fix_available with "restart needed".
func TestRestartNeeded(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingFixPublished)

	// Upgraded; cron and a login shell still run the old library.
	e.processes = stillLoaded()
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Changed != 1 || r.Closed != 0 {
		t.Fatalf("after the upgrade: %+v", r)
	}
	f := e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	if want := []string{"bash (pid 900)", "cron.service"}; !slices.Equal(f.Restart, want) {
		t.Errorf("restart %q, want %q", f.Restart, want)
	}
	if want := []string{"fixed version 3.0.23-1~deb12u1 or newer installed; restart needed: bash (pid 900), cron.service"}; !slices.Equal(f.Reasons, want) {
		t.Errorf("reasons %q", f.Reasons)
	}
	if f.Reboot || f.FixedVersion != "3.0.23-1~deb12u1" || f.Installed != "3.0.23-1~deb12u1" ||
		len(f.Binaries) != 1 || f.Binaries[0].Version != "3.0.23-1~deb12u1" {
		t.Errorf("finding %+v", f)
	}

	// The same again: no change.
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Changed+r.Closed+r.Opened != 0 {
		t.Fatalf("unchanged: %+v", r)
	}

	// cron restarted; the shell still runs.
	e.processes = stillLoaded()[2:]
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Changed != 1 {
		t.Fatalf("after restarting cron: %+v", r)
	}
	if f := e.wantState("CVE-2099-0001", store.FindingFixAvailable); !slices.Equal(f.Restart, []string{"bash (pid 900)"}) {
		t.Errorf("restart %q", f.Restart)
	}

	// Everything restarted (only the container still maps its own copy).
	e.processes = stillLoaded()[3:]
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after restarting: %+v", r)
	}
	f = e.wantState("CVE-2099-0001", store.FindingRemediated)
	if want := []string{"fixed version 3.0.23-1~deb12u1 or newer installed"}; !slices.Equal(f.Reasons, want) || f.Restart != nil {
		t.Errorf("remediated: %+v", f)
	}
	if got := e.events(f); !slices.Equal(got, []string{">fix_published", "fix_published>fix_available", "fix_available>remediated"}) {
		t.Errorf("events %q", got)
	}
}

// A fix already installed at the first scan opens nothing, even while old
// code still runs: which advisories the running code has is not known,
// and every past advisory of the source would open. No version is kept
// for a restart (ADR 0013 amendment), so an advisory published later
// opens nothing either.
func TestRestartOpensNothingNew(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	e.processes = stillLoaded()
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Opened != 0 {
		t.Fatalf("nothing may open: %+v", r)
	}
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"),
		adv("openssl", "CVE-2099-0002", "resolved", "3.0.23-1~deb12u1"))
	if r := e.match(); r.Opened != 0 {
		t.Fatalf("an unknown previous version keeps nothing: %+v", r)
	}
}

// The restart gap (ADR 0010): on the host's first scan, the fix is already
// installed and cron and a login shell started before the upgrade. dpkg's
// log tells the version they loaded, so its advisories that the installed
// version fixes open with "restart needed"; one already fixed in that
// version does not.
func TestRestartFromLogOnFirstScan(t *testing.T) {
	const u1, u2 = "3.0.21-1~deb12u1", "3.0.23-1~deb12u1"
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2), adv("openssl", "CVE-2099-0002", "resolved", u1))
	upgraded := e.now.Add(-24 * time.Hour)
	e.processes = startedAt(stillLoaded(), upgraded.Add(-time.Hour))
	e.packageLog = &model.PackageLog{Since: upgraded.Add(-30 * 24 * time.Hour), Upgrades: []model.PackageUpgrade{
		{Time: upgraded, Package: "libssl3:amd64", From: u1, To: u2}}}
	e.scan([]model.Package{pkg("libssl3", "openssl", u2)})
	if r := e.match(); r.Opened != 1 {
		t.Fatalf("first scan: %+v", r)
	}
	f := e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	if want := []string{"fixed version " + u2 + " or newer installed; restart needed: bash (pid 900), cron.service"}; !slices.Equal(f.Reasons, want) {
		t.Errorf("reasons %q", f.Reasons)
	}
	if _, ok := e.findings()["CVE-2099-0002"]; ok {
		t.Error("CVE-2099-0002 is fixed in the version loaded: nothing to restart for it")
	}
	if p := e.state().Pending.Restarts; len(p) != 2 || p[0].Unknown != nil || p[1].Unknown != nil {
		t.Errorf("the version loaded is known: %+v", p)
	}

	// Restarted: it closes.
	e.processes = stillLoaded()[3:]
	e.scan([]model.Package{pkg("libssl3", "openssl", u2)})
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after restarting: %+v", r)
	}
}

// When neither a version kept nor dpkg's log tells what a process loaded,
// its pending restart says why the security relevance is unknown; started
// after the last upgrade logged, it says that.
func TestRestartLoadedUnknown(t *testing.T) {
	const u2 = "3.0.23-1~deb12u1"
	for _, tc := range []struct {
		name string
		log  *model.PackageLog
		want string
	}{
		{"older collector", nil, "upgrade history not collected (older collector)"},
		{"no log", &model.PackageLog{Upgrades: []model.PackageUpgrade{}}, "no /var/log/dpkg.log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2))
			e.processes = startedAt(stillLoaded(), e.now.Add(-time.Hour))
			e.packageLog = tc.log
			e.scan([]model.Package{pkg("libssl3", "openssl", u2)})
			if r := e.match(); r.Opened != 0 {
				t.Fatalf("nothing may open: %+v", r)
			}
			want := []store.PendingRestart{
				{Target: "bash (pid 900)", Packages: []string{"libssl3:amd64"}, Unknown: []store.UnknownLoaded{{Package: "libssl3:amd64", Reason: tc.want}}},
				{Target: "cron.service", Packages: []string{"libssl3:amd64"}, Unknown: []store.UnknownLoaded{{Package: "libssl3:amd64", Reason: tc.want}}},
			}
			if got := e.state().Pending.Restarts; !reflect.DeepEqual(got, want) {
				t.Errorf("pending\n%+v\nwant\n%+v", got, want)
			}
		})
	}
}

// startedAt sets the start of every process of groups.
func startedAt(groups []model.ProcessGroup, start time.Time) []model.ProcessGroup {
	for i := range groups {
		for j := range groups[i].RestartNeeded {
			groups[i].RestartNeeded[j].Start = start
		}
	}
	return groups
}

// ADR 0013 amendment: the version kept for a restart is the oldest whose
// files are still loaded. With u1 → u2 → u3 and a service running since
// u1, the finding lists the advisories open at u1, also one published
// after the upgrade, with or without a scan of u2 in between.
func TestRestartKeepsOldestLoaded(t *testing.T) {
	const u1, u2, u3 = "3.0.21-1~deb12u1", "3.0.22-1~deb12u1", "3.0.23-1~deb12u1"
	for _, scanU2 := range []bool{false, true} {
		e := newEnv(t)
		e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2))
		e.scan([]model.Package{pkg("libssl3", "openssl", u1)})
		e.match()
		e.wantState("CVE-2099-0001", store.FindingFixPublished)

		// cron and a login shell keep running u1 through every upgrade.
		e.processes = stillLoaded()
		if scanU2 {
			e.scan([]model.Package{pkg("libssl3", "openssl", u2)})
			e.match()
		}
		e.scan([]model.Package{pkg("libssl3", "openssl", u3)})
		e.match()
		e.wantState("CVE-2099-0001", store.FindingFixAvailable)

		// Published after the upgrade, fixed in u2: open at u1, which still
		// runs. Kept at u2 instead, it would open nothing.
		e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2),
			adv("openssl", "CVE-2099-0002", "resolved", u2), adv("openssl", "CVE-2099-0003", "resolved", u1))
		if r := e.match(); r.Opened != 1 {
			t.Fatalf("scan of u2 %v: %+v", scanU2, r)
		}
		f := e.wantState("CVE-2099-0002", store.FindingFixAvailable)
		if want := []string{"fixed version " + u2 + " or newer installed; restart needed: bash (pid 900), cron.service"}; !slices.Equal(f.Reasons, want) {
			t.Errorf("reasons %q", f.Reasons)
		}
		if f.Installed != u3 || !slices.Equal(f.Restart, []string{"bash (pid 900)", "cron.service"}) ||
			f.Usage.InUse != store.UsageYes || f.Urgency != "medium" || f.TrackerStatus != "resolved" {
			t.Errorf("finding %+v", f)
		}
		if _, ok := e.findings()["CVE-2099-0003"]; ok {
			t.Error("CVE-2099-0003 is fixed in u1: nothing to restart for it")
		}

		// Restarted: both close, and the kept version goes.
		e.processes = stillLoaded()[3:]
		e.scan([]model.Package{pkg("libssl3", "openssl", u3)})
		if r := e.match(); r.Closed != 2 {
			t.Fatalf("after restarting: %+v", r)
		}
		e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2),
			adv("openssl", "CVE-2099-0002", "resolved", u2), adv("openssl", "CVE-2099-0004", "resolved", u3))
		if r := e.match(); r.Opened+r.Changed != 0 {
			t.Fatalf("nothing kept after the restart: %+v", r)
		}
	}
}

// Two processes hold different old versions: cron since u1, a login shell
// since u2, u3 installed. After cron restarts, the shell still maps
// replaced files, so u1 stays kept and its advisory fixed in u2 stays open
// for the shell: which version a process loaded is not known, and rather
// too much is reported than too little (maintainer, 2026-12-20).
func TestRestartTwoProcessesDifferentVersions(t *testing.T) {
	const u1, u2, u3 = "3.0.21-1~deb12u1", "3.0.22-1~deb12u1", "3.0.23-1~deb12u1"
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2), adv("openssl", "CVE-2099-0002", "resolved", u3))
	e.scan([]model.Package{pkg("libssl3", "openssl", u1)})
	e.match()
	cron, shell := stillLoaded()[:1], stillLoaded()[2:3]

	e.processes = cron // the shell starts after this scan, on u2
	e.scan([]model.Package{pkg("libssl3", "openssl", u2)})
	e.match()
	e.processes = append(slices.Clone(cron), shell...)
	e.scan([]model.Package{pkg("libssl3", "openssl", u3)})
	e.match()

	e.processes = shell // cron restarted
	e.scan([]model.Package{pkg("libssl3", "openssl", u3)})
	e.match()
	for _, id := range []string{"CVE-2099-0001", "CVE-2099-0002"} {
		if f := e.wantState(id, store.FindingFixAvailable); !slices.Equal(f.Restart, []string{"bash (pid 900)"}) {
			t.Errorf("%s: restart %q", id, f.Restart)
		}
	}
	// Published now, fixed in u2: open at u1, which stays kept.
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", u2), adv("openssl", "CVE-2099-0002", "resolved", u3),
		adv("openssl", "CVE-2099-0005", "resolved", u2))
	if r := e.match(); r.Opened != 1 {
		t.Fatalf("%+v", r)
	}
	e.wantState("CVE-2099-0005", store.FindingFixAvailable)
}

// A finding closed while procmaps could not tell reopens once procmaps
// shows the old code still running: the version was kept meanwhile.
func TestRestartReopensAfterUnknown(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.match()
	e.procmaps = model.StatusFailed
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingRemediated)

	e.procmaps, e.processes = "", stillLoaded()
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Opened != 1 {
		t.Fatalf("%+v", r)
	}
	f := e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	if got := e.events(f); !slices.Equal(got, []string{">fix_published", "fix_published>remediated", "remediated>fix_available"}) {
		t.Errorf("events %q", got)
	}
}

// When procmaps cannot tell, the fix installed closes the finding, with
// the reason that the restart state is unknown (ADR 0010).
func TestRestartUnknown(t *testing.T) {
	noIndex := stillLoaded()
	noIndex[1].PackageIndex = "unavailable"
	tests := []struct {
		name     string
		procmaps model.CollectorStatus
		groups   []model.ProcessGroup
		reason   string
	}{
		{"procmaps failed", model.StatusFailed, nil, "restart state unknown (procmaps failed)"},
		{"procmaps not collected", "-", nil, "restart state unknown (procmaps not collected)"},
		{"no host file index", "", noIndex, "restart state unknown (host processes could not be mapped to packages)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
			e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
			e.match()
			e.procmaps, e.processes = tc.procmaps, tc.groups
			e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
			if r := e.match(); r.Closed != 1 {
				t.Fatalf("%+v", r)
			}
			f := e.wantState("CVE-2099-0001", store.FindingRemediated)
			if want := []string{"fixed version 3.0.23-1~deb12u1 or newer installed", tc.reason}; !slices.Equal(f.Reasons, want) {
				t.Errorf("reasons %q, want %q", f.Reasons, want)
			}
		})
	}
}

func TestNewRestart(t *testing.T) {
	r := NewRestart(stillLoaded())
	if r.Unknown != "" {
		t.Fatal(r.Unknown)
	}
	bins := []store.Component{{Name: "libssl3", Arch: "amd64"}, {Name: "openssl", Arch: "amd64"}}
	if got := r.of(bins); !slices.Equal(got, []string{"bash (pid 900)", "cron.service"}) {
		t.Errorf("%q", got)
	}
	if got := r.of([]store.Component{{Name: "libc6", Arch: "amd64"}}); got != nil {
		t.Errorf("libc6: %q", got)
	}
	if got := NewRestart(nil); got.Unknown != "" || got.of(bins) != nil {
		t.Errorf("no processes: %+v", got)
	}
}
