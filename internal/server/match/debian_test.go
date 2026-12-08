package match

import (
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestCandidateSource(t *testing.T) {
	for name, c := range map[string]struct {
		bin, src, cand, want string
		ok                   bool
	}{
		"same version":     {"3.0.22-1~deb12u2", "3.0.22-1~deb12u2", "3.0.23-1~deb12u1", "3.0.23-1~deb12u1", true},
		"same, binNMU":     {"3.0.22-1~deb12u2", "3.0.22-1~deb12u2", "3.0.23-1~deb12u1+b1", "3.0.23-1~deb12u1", true},
		"binNMU installed": {"1:2.66-4+deb12u3+b1", "1:2.66-4+deb12u3", "1:2.66-4+deb12u4", "1:2.66-4+deb12u4", true},
		// zlib1g: "Source: zlib" without a version, so the source carries
		// the binary's epoch, and so does the candidate.
		"source epoch": {"1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1", "1:1.2.13.dfsg-1+deb12u1", true},
		// testdata/dpkg/source-epoch: the source has no epoch, and the
		// tracker's fixed versions of util-linux have none either.
		"binary-only epoch":          {"1:2.38.1-5+deb12u3", "2.38.1-5+deb12u3", "1:2.38.1-5+deb12u4", "2.38.1-5+deb12u4", true},
		"binary-only epoch, binNMU":  {"1:2.38.1-5+deb12u3", "2.38.1-5+deb12u3", "1:2.38.1-5+deb12u4+b2", "2.38.1-5+deb12u4", true},
		"binary-only epoch, changed": {"1:2.38.1-5+deb12u3", "2.38.1-5+deb12u3", "2:2.38.1-5+deb12u4", "", false},
		"binary-only epoch, dropped": {"1:2.38.1-5+deb12u3", "2.38.1-5+deb12u3", "2.38.1-5+deb12u4", "", false},
		// linux-signed-amd64 6.1.192+3 builds linux-image-… 6.1.192-3.
		"template package": {"6.1.192-3", "6.1.192+3", "6.1.199-1", "", false},
		"unrelated":        {"2.0-1", "1.5-3", "2.0-2", "", false},
	} {
		got, ok := candidateSource(c.bin, c.src, c.cand)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: candidateSource(%q, %q, %q) = %q, %v; want %q, %v", name, c.bin, c.src, c.cand, got, ok, c.want, c.ok)
		}
	}
}

// The epoch cases of testdata/dpkg/source-epoch: dpkg's Source version is
// used as it is, in both directions.
//   - Epoch of the binary only (bsdutils 1:2.38.1-5+deb12u3, source
//     util-linux 2.38.1-5+deb12u3): reconstructing the epoch would sort
//     above every fixed version of util-linux and hide all its advisories.
//   - Epoch of the source, "Source: zlib" without a version (zlib1g
//     1:1.2.13.dfsg-1): the source version is the binary version with its
//     epoch; without it, 1.2.13.dfsg-1 would sort below every fix the
//     tracker names (1:1.2.13.dfsg-1+deb12u1, but also 1:1.2.11.dfsg-4).
func TestSourceVersionIsUsedAsIs(t *testing.T) {
	in := baseInput()
	in.Components = []store.Component{
		deb("bsdutils", "amd64", "1:2.38.1-5+deb12u3", "util-linux", "2.38.1-5+deb12u3"),
		deb("libcap2", "amd64", "1:2.66-4+deb12u3+b1", "libcap2", "1:2.66-4+deb12u3"),
		// As the dpkg collector records "Source: zlib" (TestDpkgSourceEpochFixture).
		deb("zlib1g", "amd64", "1:1.2.13.dfsg-1", "zlib", "1:1.2.13.dfsg-1"),
	}
	in.Advisories = []store.DebianAdvisory{
		adv("util-linux", "CVE-2099-0001", "resolved", "2.38.1-5+deb12u4"),
		adv("util-linux", "CVE-2099-0004", "resolved", "2.38.1-5+deb12u3"),
		adv("libcap2", "CVE-2099-0002", "resolved", "1:2.66-4+deb12u4"),
		adv("libcap2", "CVE-2099-0003", "resolved", "1:2.66-4+deb12u3"),
		adv("zlib", "CVE-2099-0005", "resolved", "1:1.2.13.dfsg-1+deb12u1"),
		adv("zlib", "CVE-2099-0006", "resolved", "1:1.2.11.dfsg-4"),
		adv("zlib", "CVE-2099-0007", "resolved", "1:1.2.13.dfsg-1"),
	}
	out := Debian(in)
	for key, want := range map[string]struct {
		kind, installed string
	}{
		"util-linux\x00CVE-2099-0001": {Vulnerable, "2.38.1-5+deb12u3"}, // binary-only epoch, below the fix
		"util-linux\x00CVE-2099-0004": {Fixed, ""},                      // binary-only epoch, the fixed version
		"libcap2\x00CVE-2099-0002":    {Vulnerable, "1:2.66-4+deb12u3"}, // binNMU below the fix
		"libcap2\x00CVE-2099-0003":    {Fixed, ""},                      // binNMU of the fixed version
		"zlib\x00CVE-2099-0005":       {Vulnerable, "1:1.2.13.dfsg-1"},  // source epoch, below the fix
		"zlib\x00CVE-2099-0006":       {Fixed, ""},                      // source epoch, older fix
		"zlib\x00CVE-2099-0007":       {Fixed, ""},                      // source epoch, the fixed version
	} {
		o := out[key]
		if o.Kind != want.kind || (want.kind == Vulnerable && o.Finding.Installed != want.installed) {
			t.Errorf("%q: got %s (installed %q), want %s (installed %q)", key, o.Kind, o.Finding.Installed, want.kind, want.installed)
		}
	}
}

func deb(name, arch, version, src, srcVersion string) store.Component {
	return store.Component{Kind: "deb", Name: name, Arch: arch, Version: version, SourceName: src, SourceVersion: srcVersion, Status: "installed"}
}

func adv(src, id, status, fixed string) store.DebianAdvisory {
	return store.DebianAdvisory{Release: "bookworm", Source: src, Advisory: id, Status: status, FixedVersion: fixed, Urgency: "medium"}
}

var t0 = time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)

// baseInput is a bookworm host with fresh lists of main, updates and
// security, and openssl 3.0.22 installed.
func baseInput() DebianInput {
	lists := []model.AptList{
		{ID: "main", Codename: "bookworm", Suite: "oldstable", ModifiedAt: t0.Add(-time.Hour)},
		{ID: "updates", Codename: "bookworm-updates", Suite: "oldstable-updates", ModifiedAt: t0.Add(-time.Hour)},
		{ID: "security", Codename: "bookworm-security", Suite: "oldstable-security", ModifiedAt: t0.Add(-time.Hour)},
	}
	return DebianInput{
		Release:     "bookworm",
		Components:  []store.Component{deb("libssl3", "amd64", "3.0.22-1~deb12u2", "openssl", "3.0.22-1~deb12u2")},
		Apt:         NewApt(lists, nil),
		CollectedAt: t0,
		MaxListAge:  DefaultAptListsMaxAge,
	}
}

func available(name, arch string, versions ...model.AvailableVersion) model.AvailablePackage {
	return model.AvailablePackage{Name: name, Arch: arch, Versions: versions}
}

func TestFixState(t *testing.T) {
	fix := adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1")
	offered := func(lists ...string) []model.AvailablePackage {
		return []model.AvailablePackage{available("libssl3", "amd64",
			model.AvailableVersion{Version: "3.0.23-1~deb12u1", Lists: lists},
			model.AvailableVersion{Version: "3.0.22-1~deb12u2", Lists: []string{"main"}})}
	}
	for name, c := range map[string]struct {
		change  func(in *DebianInput)
		state   string
		reasons []string
	}{
		"fix in the security lists": {
			change: func(in *DebianInput) { in.Apt = NewApt(in.Apt.Lists, offered("security")) },
			state:  store.FindingFixAvailable,
		},
		"stale lists that still offer the fix": {
			change: func(in *DebianInput) {
				in.Apt = NewApt(in.Apt.Lists, offered("security"))
				in.CollectedAt = t0.Add(10 * 24 * time.Hour)
			},
			state: store.FindingFixAvailable,
		},
		"aptsources failed": {
			change:  func(in *DebianInput) { in.Apt, in.AptUnknown = nil, AptUnknown },
			state:   store.FindingFixPublished,
			reasons: []string{"package lists unknown (aptsources failed)"},
		},
		"no security repository, stale lists": {
			change: func(in *DebianInput) {
				in.Apt = NewApt(in.Apt.Lists[:2], []model.AvailablePackage{available("libssl3", "amd64",
					model.AvailableVersion{Version: "3.0.22-1~deb12u2", Lists: []string{"main"}})})
				in.CollectedAt = t0.Add(3*24*time.Hour + 2*time.Hour)
			},
			state: store.FindingFixPublished,
			reasons: []string{"security repository not configured (no package list for bookworm-security)",
				"apt lists 3 days old", "the configured package sources offer openssl 3.0.22-1~deb12u2 at most (libssl3), older than the fix"},
		},
		"only in a NotAutomatic list": {
			change: func(in *DebianInput) {
				lists := append(slices.Clone(in.Apt.Lists), model.AptList{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, ModifiedAt: t0})
				in.Apt = NewApt(lists, offered("backports"))
			},
			state:   store.FindingFixPublished,
			reasons: []string{"the configured package sources offer openssl 3.0.22-1~deb12u2 at most (libssl3), older than the fix"},
		},
		"NotAutomatic with ButAutomaticUpgrades": {
			change: func(in *DebianInput) {
				lists := append(slices.Clone(in.Apt.Lists), model.AptList{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, ButAutomaticUpgrades: true, ModifiedAt: t0})
				in.Apt = NewApt(lists, offered("backports"))
			},
			state: store.FindingFixAvailable,
		},
		"a list that failed to read": {
			change: func(in *DebianInput) {
				lists := slices.Clone(in.Apt.Lists)
				lists[2].Error = "truncated"
				in.Apt = NewApt(lists, offered("security"))
			},
			state: store.FindingFixPublished,
			reasons: []string{"security repository not configured (no package list for bookworm-security)",
				"the configured package sources offer openssl 3.0.22-1~deb12u2 at most (libssl3), older than the fix"},
		},
		"not in any list": {
			state:   store.FindingFixPublished,
			reasons: []string{"not in the configured package sources: libssl3"},
		},
		"candidate not comparable": {
			change: func(in *DebianInput) {
				in.Components = []store.Component{deb("libssl3", "amd64", "3.0.22-1~deb12u2", "openssl", "3.0.22+1")}
				in.Apt = NewApt(in.Apt.Lists, offered("security"))
			},
			state:   store.FindingFixPublished,
			reasons: []string{"candidate version not comparable: libssl3 3.0.23-1~deb12u1 (installed 3.0.22-1~deb12u2 from source version 3.0.22+1)"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := baseInput()
			in.Advisories = []store.DebianAdvisory{fix}
			if c.change != nil {
				c.change(&in)
			}
			o := Debian(in)["openssl\x00CVE-2099-0001"]
			if o.Kind != Vulnerable || o.Finding.State != c.state || !slices.Equal(o.Finding.Reasons, c.reasons) {
				t.Errorf("got %s %s %q\nwant %s %q", o.Kind, o.Finding.State, o.Finding.Reasons, c.state, c.reasons)
			}
		})
	}
}

func TestOutcomes(t *testing.T) {
	in := baseInput()
	in.Components = []store.Component{
		deb("libssl3", "amd64", "3.0.22-1~deb12u2", "openssl", "3.0.22-1~deb12u2"),
		// A partial upgrade: one binary has the fix, one has not.
		deb("libssl3", "i386", "3.0.23-1~deb12u1", "openssl", "3.0.23-1~deb12u1"),
		// Removed, configuration left: not installed.
		{Kind: "deb", Name: "nginx", Arch: "amd64", Version: "1.22.1-9", SourceName: "nginx", SourceVersion: "1.22.1-9", Status: "config-files"},
		// Half-configured packages have their files on disk.
		{Kind: "deb", Name: "curl", Arch: "amd64", Version: "7.88.1-10", SourceName: "curl", SourceVersion: "7.88.1-10", Status: "half-configured"},
		deb("linux-image-6.1.0-57-amd64", "amd64", "6.1.192-3", "linux-signed-amd64", "6.1.192+3"),
		deb("linux-libc-dev", "amd64", "6.1.192-3", "linux", "6.1.192-3"),
	}
	in.Advisories = []store.DebianAdvisory{
		adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"),
		adv("nginx", "CVE-2099-0002", "open", ""),
		adv("curl", "CVE-2099-0003", "open", ""),
		adv("linux", "CVE-2099-0004", "open", ""),
		adv("linux-signed-amd64", "CVE-2099-0005", "open", ""),
		adv("curl", "CVE-2099-0006", "unknown-status", ""),
	}
	out := Debian(in)
	o := out["openssl\x00CVE-2099-0001"]
	if o.Kind != Vulnerable || len(o.Finding.Binaries) != 1 || o.Finding.Binaries[0].Arch != "amd64" || o.Finding.Installed != "3.0.22-1~deb12u2" {
		t.Errorf("partial upgrade: %+v", o)
	}
	if _, ok := out["nginx\x00CVE-2099-0002"]; ok {
		t.Error("config-files package matched")
	}
	if o := out["curl\x00CVE-2099-0003"]; o.Kind != Vulnerable || o.Finding.State != store.FindingAffected || o.Finding.Unconfirmed != "" {
		t.Errorf("half-configured curl: %+v", o)
	}
	for _, k := range []string{"linux\x00CVE-2099-0004", "linux-signed-amd64\x00CVE-2099-0005"} {
		if _, ok := out[k]; ok {
			t.Errorf("kernel source matched: %s", k)
		}
	}
	if o := out["curl\x00CVE-2099-0006"]; o.Finding.Unconfirmed == "" {
		t.Errorf("unknown tracker status is not unconfirmed: %+v", o)
	}
}

// The host-wide causes in the package sources, each the variant of an
// apt-sources action (ADR 0010, decided 2026-12-08).
func TestAptIssues(t *testing.T) {
	lists := []model.AptList{
		{ID: "main", Codename: "bookworm", ModifiedAt: t0},
		{ID: "security", Codename: "bookworm-security", ModifiedAt: t0},
	}
	in := func(lists []model.AptList, age time.Duration) DebianInput {
		return DebianInput{Release: "bookworm", Apt: NewApt(lists, nil), CollectedAt: t0.Add(age), MaxListAge: 48 * time.Hour}
	}
	security := store.AptIssue{Variant: store.AptAddSecurity, Suite: "bookworm-security",
		Reason: "security repository not configured (no package list for bookworm-security)"}
	for name, c := range map[string]struct {
		in   DebianInput
		want []store.AptIssue
	}{
		"fine":                   {in(lists, time.Hour), nil},
		"no security repository": {in(lists[:1], time.Hour), []store.AptIssue{security}},
		"stale lists":            {in(lists, 50*time.Hour), []store.AptIssue{{Variant: store.AptRefresh, Reason: "apt lists 2 days old"}}},
		"both": {in(lists[:1], 9*24*time.Hour), []store.AptIssue{security,
			{Variant: store.AptRefresh, Reason: "apt lists 9 days old"}}},
		"aptsources failed: unknown, no cause": {DebianInput{Release: "bookworm", AptUnknown: AptUnknown}, nil},
		"no release yet":                       {DebianInput{Apt: NewApt(lists[:1], nil)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			if got := aptIssues(c.in); !slices.Equal(got, c.want) {
				t.Errorf("got %+v\nwant %+v", got, c.want)
			}
		})
	}
}
