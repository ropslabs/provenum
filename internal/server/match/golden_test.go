package match

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ropslabs/provenum/internal/collect"
	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/match")

func repoTestdata(parts ...string) string {
	return filepath.Join(append([]string{"..", "..", "..", "testdata"}, parts...)...)
}

// fixtureBuild is uname -v of the running kernel in the golden test: the
// fixture has images 6.1.0-56-amd64 (6.1.192-2) and 6.1.0-57-amd64
// (6.1.192-3), and the older one runs. /proc is synthetic, in the format of
// Debian's kernel packaging.
const fixtureBuild = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-2 (2026-11-14)"

// fixtureSnapshot collects the Debian 12 root filesystem fixture (official
// debian:12 image, see testdata/rootfs/SOURCE.md) with the collectors the
// matcher depends on.
func fixtureSnapshot(t *testing.T) *model.Snapshot {
	t.Helper()
	return rootfsSnapshot(t, "debian-12", "6.1.0-56-amd64", fixtureBuild)
}

// rootfsSnapshot collects a root filesystem fixture with a synthetic /proc
// naming the running kernel.
func rootfsSnapshot(t *testing.T, fixture, release, build string) *model.Snapshot {
	t.Helper()
	root, closer, err := rootfs.Open(repoTestdata("rootfs", fixture))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	proc := fstest.MapFS{
		"sys/kernel/osrelease": {Data: []byte(release + "\n")},
		"sys/kernel/version":   {Data: []byte(build + "\n")},
	}
	runner, err := collect.NewRunner(30*time.Second, collect.OSReleaseCollector{Root: root}, collect.DpkgCollector{Root: root},
		collect.AptSourcesCollector{Root: root}, collect.DpkgFilesCollector{Root: root}, collect.KernelCollector{Root: root, Proc: proc})
	if err != nil {
		t.Fatal(err)
	}
	snap := runner.Snapshot(t.Context(), model.Agent{Name: "provenum-collect", Version: "test"})
	for _, c := range snap.Collectors {
		if c.Status != model.StatusOK {
			t.Fatalf("collector %s: %s %s", c.Name, c.Status, c.Error)
		}
	}
	return snap
}

// fixtureComponents turns snapshot packages into stored components.
func fixtureComponents(snap *model.Snapshot) []store.Component {
	out := make([]store.Component, 0, len(snap.Packages))
	for _, p := range snap.Packages {
		out = append(out, store.Component{Kind: "deb", Name: p.Name, Arch: p.Arch, Version: p.Version,
			SourceName: p.SourceName, SourceVersion: p.SourceVersion, Status: p.Status})
	}
	return out
}

// goldenAdvisories are SYNTHETIC tracker rows (CVE-2099-…, TEMP-…): the
// licence of real tracker data is not clarified yet (ADR 0009). Source
// packages and versions are those of the Debian 12 fixture, chosen to
// cover every case of the matcher.
func goldenAdvisories() []store.DebianAdvisory {
	row := func(src, adv, status, fixed, urgency string) store.DebianAdvisory {
		return store.DebianAdvisory{Release: "bookworm", Source: src, Advisory: adv, Status: status, FixedVersion: fixed, Urgency: urgency}
	}
	nodsa := row("glibc", "CVE-2099-0004", "open", "", "low")
	nodsa.NoDSA, nodsa.NoDSAReason = "Minor issue", "postponed"
	trixie := row("openssl", "CVE-2099-0099", "open", "", "high")
	trixie.Release = "trixie"
	return []store.DebianAdvisory{
		// util-linux: the source has no epoch, its binary bsdutils has 1:
		// (testdata/dpkg/source-epoch). Fixed in the next update: affected.
		row("util-linux", "CVE-2099-0001", "resolved", "2.38.1-5+deb12u4", "medium"),
		// ... and fixed in exactly the installed version: no finding.
		row("util-linux", "CVE-2099-0002", "resolved", "2.38.1-5+deb12u3", "medium"),
		// libcap2: binNMU (+b1) of a fixed source version: no finding.
		row("libcap2", "CVE-2099-0003", "resolved", "1:2.66-4+deb12u2", "low"),
		// No fix in Debian: affected, with the no-dsa note.
		nodsa,
		// A TEMP ID is an advisory of its own (ADR 0010).
		row("glibc", "TEMP-0000000-1A2B3C", "open", "", "not yet assigned"),
		// Not determined yet: affected, unconfirmed.
		row("zlib", "CVE-2099-0005", "undetermined", "", "not yet assigned"),
		// Never affected in bookworm: no finding.
		row("shadow", "CVE-2099-0006", "resolved", "0", "unimportant"),
		// A fix newer than the apt lists offer: fix_published.
		row("openssl", "CVE-2099-0007", "resolved", "3.0.23-1~deb12u1", "high"),
		// Older than the installed version: no finding.
		row("openssl", "CVE-2099-0008", "resolved", "3.0.11-1~deb12u2", "high"),
		// The kernel: compared with the running build 6.1.192-2, not with
		// the newest installed image. No fix: affected.
		row("linux", "CVE-2099-0009", "open", "", "high"),
		// Fixed in the installed, not running image: reboot needed.
		row("linux", "CVE-2099-0012", "resolved", "6.1.192-3", "high"),
		// Fixed in the running build: no finding.
		row("linux", "CVE-2099-0013", "resolved", "6.1.192-2", "high"),
		// Fixed in a kernel neither installed nor in the lists: fix_published.
		row("linux", "CVE-2099-0014", "resolved", "6.1.199-1", "high"),
		// The tracker never names the signed template source.
		row("linux-signed-amd64", "CVE-2099-0015", "open", "", "high"),
		// Not installed: nothing.
		row("apache2", "CVE-2099-0010", "resolved", "2.4.66-1~deb12u1", "high"),
		// A fix the apt lists offer (zlib1g 1:1.2.13.dfsg-1+deb12u1 is in
		// bookworm-security): fix_available.
		row("zlib", "CVE-2099-0011", "resolved", "1:1.2.13.dfsg-1+deb12u1", "high"),
		// Another release: ignored for a bookworm host.
		trixie,
	}
}

// TestGoldenDebian12 matches the Debian 12 fixture against synthetic
// tracker rows and compares the outcome with testdata/match/debian-12.golden.json.
func TestGoldenDebian12(t *testing.T) {
	snap := fixtureSnapshot(t)
	apt := NewApt(snap.AptLists, snap.Available)
	newest := time.Time{}
	for _, l := range snap.AptLists {
		if l.ModifiedAt.After(newest) {
			newest = l.ModifiedAt
		}
	}
	k := snap.Host.Kernel
	in := DebianInput{Release: "bookworm", Components: fixtureComponents(snap), Advisories: goldenAdvisories(),
		Apt: apt, CollectedAt: newest.Add(time.Hour), MaxListAge: DefaultAptListsMaxAge,
		Kernel: &KernelInput{Running: k.Running, Build: k.Build, RunningPackage: k.RunningPackage, Images: k.Installed}}
	if gaps := KernelGaps(in); len(gaps) != 0 {
		t.Errorf("kernel gaps: %+v", gaps)
	}
	compareGolden(t, "debian-12", Debian(in))
}

type goldenFinding struct {
	Ecosystem     string                `json:"ecosystem"`
	State         string                `json:"state"`
	Reasons       []string              `json:"reasons,omitempty"`
	Unconfirmed   string                `json:"unconfirmed,omitempty"`
	Installed     string                `json:"installed"`
	FixedVersion  string                `json:"fixed_version,omitempty"`
	Binaries      []store.FindingBinary `json:"binaries"`
	TrackerStatus string                `json:"tracker_status"`
	Urgency       string                `json:"urgency"`
	NoDSA         string                `json:"nodsa,omitempty"`
	NoDSAReason   string                `json:"nodsa_reason,omitempty"`
}

func toGolden(f store.Finding) *goldenFinding {
	return &goldenFinding{Ecosystem: f.Ecosystem, State: f.State, Reasons: f.Reasons, Unconfirmed: f.Unconfirmed,
		Installed: f.Installed, FixedVersion: f.FixedVersion, Binaries: f.Binaries, TrackerStatus: f.TrackerStatus,
		Urgency: f.Urgency, NoDSA: f.NoDSA, NoDSAReason: f.NoDSAReason}
}

type keyedOutcome struct {
	Outcome
	source, advisory string
}

func sortedOutcomes(m map[string]Outcome) []keyedOutcome {
	out := make([]keyedOutcome, 0, len(m))
	for k, o := range m {
		src, adv, _ := strings.Cut(k, "\x00")
		out = append(out, keyedOutcome{Outcome: o, source: src, advisory: adv})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].source != out[j].source {
			return out[i].source < out[j].source
		}
		return out[i].advisory < out[j].advisory
	})
	return out
}

// compareGolden writes the outcomes as golden JSON and compares them with
// testdata/match/<name>.golden.json.
func compareGolden(t *testing.T, name string, out map[string]Outcome) {
	t.Helper()
	type golden struct {
		Source   string         `json:"source"`
		Advisory string         `json:"advisory"`
		Outcome  string         `json:"outcome"`
		Finding  *goldenFinding `json:"finding,omitempty"`
	}
	var got []golden
	for _, o := range sortedOutcomes(out) {
		g := golden{Source: o.source, Advisory: o.advisory, Outcome: o.Kind}
		if o.Kind == Vulnerable {
			g.Finding = toGolden(o.Finding)
		}
		got = append(got, g)
	}
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := repoTestdata("match", name+".golden.json")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/server/match -run Golden -update)", err)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("outcome differs from %s (run with -update and review the diff):\n%s", path, b)
	}
}

// goldenUbuntuRows are SYNTHETIC rows of Canonical's data (CVE-2099-…) for
// the packages and versions of the Ubuntu 24.04 fixture, chosen to cover
// every case of the Ubuntu path.
func goldenUbuntuRows() []store.UbuntuAdvisory {
	row := func(src, adv, fixed, priority string) store.UbuntuAdvisory {
		return store.UbuntuAdvisory{Release: "24.04", Source: src, Advisory: adv, FixedVersion: fixed, Priority: priority}
	}
	pro := func(r store.UbuntuAdvisory) store.UbuntuAdvisory { r.Pro = true; return r }
	jammy := row("openssl", "CVE-2099-0199", "3.0.2-0ubuntu1.20", "high")
	jammy.Release = "22.04"
	return []store.UbuntuAdvisory{
		// A fix newer than the apt lists offer: fix_published.
		row("openssl", "CVE-2099-0101", "3.0.13-0ubuntu3.18", "medium"),
		// Fixed in exactly the installed version: no finding.
		row("openssl", "CVE-2099-0102", "3.0.13-0ubuntu3.17", "high"),
		// Unfixed in the standard archive, fixed in Ubuntu Pro, which the
		// host does not have: fix_published, Ubuntu Pro first.
		row("curl", "CVE-2099-0103", "", "medium"),
		pro(row("curl", "CVE-2099-0103", "8.5.0-2ubuntu10.16+esm1", "medium")),
		// No fix: affected, Ubuntu's priority kept.
		row("zlib", "CVE-2099-0104", "", "negligible"),
		// util-linux: the source has no epoch, its binary bsdutils has 1:.
		// Fixed in the installed version: no finding.
		row("util-linux", "CVE-2099-0105", "2.39.3-9ubuntu6.6", "low"),
		// glibc: a fix not yet in the lists.
		row("glibc", "CVE-2099-0106", "2.39-0ubuntu8.13", "high"),
		// A Pro fix older than the installed version: no finding.
		pro(row("nginx", "CVE-2099-0107", "1.24.0-2ubuntu7.5+esm1", "low")),
		// Not installed: nothing.
		row("apache2", "CVE-2099-0108", "2.4.58-1ubuntu8.9", "high"),
		// Another release: ignored for a 24.04 host.
		jammy,
	}
}

// TestGoldenUbuntu2404 matches the Ubuntu 24.04 fixture against synthetic
// rows of Canonical's data and compares the outcome with
// testdata/match/ubuntu-24.04.golden.json.
func TestGoldenUbuntu2404(t *testing.T) {
	snap := rootfsSnapshot(t, "ubuntu-24.04", "6.8.0-149-generic", "#149-Ubuntu SMP PREEMPT_DYNAMIC Fri Nov 14 10:00:00 UTC 2026")
	apt := NewApt(snap.AptLists, snap.Available)
	newest := time.Time{}
	for _, l := range snap.AptLists {
		if l.ModifiedAt.After(newest) {
			newest = l.ModifiedAt
		}
	}
	k := snap.Host.Kernel
	in := DebianInput{Release: "noble", Distro: DistroUbuntu, FeedRelease: "24.04", Components: fixtureComponents(snap),
		Advisories: UbuntuRows(goldenUbuntuRows()), Apt: apt, AptLists: snap.AptLists, AptSources: snap.AptSources,
		CollectedAt: newest.Add(time.Hour), MaxListAge: DefaultAptListsMaxAge,
		Kernel: &KernelInput{Running: k.Running, Build: k.Build, RunningPackage: k.RunningPackage, Images: k.Installed}}
	in.ESM = esmOf(in)
	if len(in.ESM.Active) != 0 {
		t.Errorf("ESM: %+v", in.ESM)
	}
	// The signed GA image (linux-signed) is the variant linux, its build
	// from uname.
	if rk := ubuntuKernelOf(in, Installed(in.Components)); rk.source != "linux" || rk.version.s != "6.8.0-149.149" || !rk.exact || len(rk.gaps) != 0 {
		t.Errorf("kernel: %+v", rk)
	}
	compareGolden(t, "ubuntu-24.04", Debian(in))
}
