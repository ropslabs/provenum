package match

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// trackerView serves tracker rows and counts the reads; the rest of
// store.MatchView is not used by assessments.
type trackerView struct {
	store.MatchView
	rows  []store.DebianAdvisory
	reads [][]string
}

func (v *trackerView) DebianAdvisories(release string, sources []string) ([]store.DebianAdvisory, error) {
	v.reads = append(v.reads, slices.Clone(sources))
	var out []store.DebianAdvisory
	for _, r := range v.rows {
		if r.Release == release && slices.Contains(sources, r.Source) {
			out = append(out, r)
		}
	}
	return out, nil
}

func TestOpenAt(t *testing.T) {
	row := func(adv, status, fixed string) store.DebianAdvisory {
		return store.DebianAdvisory{Release: "bookworm", Source: "openssl", Advisory: adv, Status: status, FixedVersion: fixed}
	}
	v := &trackerView{rows: []store.DebianAdvisory{
		row("CVE-2099-0001", "resolved", "3.0.17-1~deb12u2"), // fixed later: open
		row("CVE-2099-0002", "resolved", "3.0.17-1~deb12u1"), // fixed in it: not open
		row("CVE-2099-0003", "resolved", "3.0.11-1~deb12u2"), // fixed earlier: not open
		row("CVE-2099-0004", "resolved", "0"),                // never affected
		row("CVE-2099-0005", "open", ""),                     // no fix
		row("CVE-2099-0006", "undetermined", ""),             // unconfirmed, still open
		row("CVE-2099-0007", "resolved", "not a version"),    // invalid fix: open (unconfirmed)
	}}
	var a assessments
	srcs, err := a.sources(v, 1, "bookworm", []string{"openssl"})
	if err != nil {
		t.Fatal(err)
	}
	advisories := func(version string) []string {
		var out []string
		for _, i := range a.openAt(srcs["openssl"], version) {
			out = append(out, srcs["openssl"].rows[i].Advisory)
		}
		return out
	}
	if got, want := advisories("3.0.17-1~deb12u1"), []string{"CVE-2099-0001", "CVE-2099-0005", "CVE-2099-0006", "CVE-2099-0007"}; !slices.Equal(got, want) {
		t.Errorf("open at 3.0.17-1~deb12u1: %v, want %v", got, want)
	}
	// An invalid installed version cannot be compared: everything but the
	// never affected row stays open (the finding is unconfirmed).
	if got := advisories("not:valid:"); len(got) != 6 {
		t.Errorf("open at an invalid version: %v", got)
	}
	if got := advisories("3.0.17-1~deb12u2"); slices.Contains(got, "CVE-2099-0001") {
		t.Errorf("fixed version still open: %v", got)
	}
}

func TestAssessmentsShared(t *testing.T) {
	v := &trackerView{rows: goldenAdvisories()}
	var a assessments
	if _, err := a.sources(v, 7, "bookworm", []string{"openssl", "zlib", "nginx"}); err != nil {
		t.Fatal(err)
	}
	// Cached, also nginx, which has no rows: no second read.
	srcs, err := a.sources(v, 7, "bookworm", []string{"nginx", "openssl"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.reads) != 1 || len(srcs) != 2 || len(srcs["nginx"].rows) != 0 || len(srcs["openssl"].rows) != 2 {
		t.Fatalf("reads %v, sources %v", v.reads, srcs)
	}
	// Only what is missing is read.
	if _, err := a.sources(v, 7, "bookworm", []string{"openssl", "glibc"}); err != nil {
		t.Fatal(err)
	}
	if len(v.reads) != 2 || !slices.Equal(v.reads[1], []string{"glibc"}) {
		t.Fatalf("reads %v", v.reads)
	}
	// A new generation drops the cache.
	if _, err := a.sources(v, 8, "bookworm", []string{"openssl"}); err != nil {
		t.Fatal(err)
	}
	if len(v.reads) != 3 {
		t.Fatalf("reads after a new generation: %v", v.reads)
	}
	// Releases are kept apart.
	srcs, err = a.sources(v, 8, "trixie", []string{"openssl"})
	if err != nil || len(srcs["openssl"].rows) != 1 || srcs["openssl"].rows[0].Advisory != "CVE-2099-0099" {
		t.Fatalf("trixie: %v %v", srcs, err)
	}
}

// TestRelevantRowsSameOutcome: matching only the relevant rows gives the
// same findings as matching every row (the golden fixture covers every
// case), plus the outcome of each open finding's advisory.
func TestRelevantRowsSameOutcome(t *testing.T) {
	snap := fixtureSnapshot(t)
	k := snap.Host.Kernel
	in := DebianInput{Release: "bookworm", Components: fixtureComponents(snap), Advisories: goldenAdvisories(),
		Apt: NewApt(snap.AptLists, snap.Available), CollectedAt: time.Now(), MaxListAge: DefaultAptListsMaxAge,
		Kernel: &KernelInput{Running: k.Running, Build: k.Build, RunningPackage: k.RunningPackage, Images: k.Installed}}
	all := Debian(in)

	installed := Installed(in.Components)
	var names []string
	for src := range installed {
		names = append(names, src)
	}
	var a assessments
	srcs, err := a.sources(&trackerView{rows: goldenAdvisories()}, 1, "bookworm", names)
	if err != nil {
		t.Fatal(err)
	}
	// An open finding of openssl whose advisory is fixed in the installed
	// version: its row is needed to close it.
	open := map[string][]string{"openssl": {"CVE-2099-0008"}}
	rel := in
	rel.Advisories = a.relevantRows(srcs, installed, kernelOf(in, installed), open, nil, kernelSource, nil)
	some := Debian(rel)

	vulnerable := func(m map[string]Outcome) map[string]Outcome {
		out := map[string]Outcome{}
		for key, o := range m {
			if o.Kind == Vulnerable {
				out[key] = o
			}
		}
		return out
	}
	if got, want := vulnerable(some), vulnerable(all); len(want) == 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("findings differ:\n got %v\nwant %v", got, want)
	}
	if o, ok := some["openssl\x00CVE-2099-0008"]; !ok || o.Kind != Fixed {
		t.Errorf("outcome of the open finding: %+v %v", o, ok)
	}
	if len(rel.Advisories) >= len(in.Advisories) {
		t.Errorf("%d relevant rows of %d: nothing left out", len(rel.Advisories), len(in.Advisories))
	}
	if !listed(srcs, "openssl", "CVE-2099-0008") || listed(srcs, "openssl", "CVE-2099-0100") || listed(srcs, "nginx", "CVE-2099-0008") {
		t.Error("listed")
	}
}
