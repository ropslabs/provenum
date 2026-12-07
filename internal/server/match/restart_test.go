package match

import (
	"slices"
	"testing"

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
// and every past advisory of the source would open.
func TestRestartOpensNothingNew(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	e.processes = stillLoaded()
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Opened != 0 {
		t.Fatalf("nothing may open: %+v", r)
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
