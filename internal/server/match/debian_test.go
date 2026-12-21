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
		cause   string // FixCause of the last reason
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
			cause:   CauseListsUnknown,
		},
		"no security repository, stale lists": {
			change: func(in *DebianInput) {
				in.Apt = NewApt(in.Apt.Lists[:2], []model.AvailablePackage{available("libssl3", "amd64",
					model.AvailableVersion{Version: "3.0.22-1~deb12u2", Lists: []string{"main"}})})
				in.CollectedAt = t0.Add(3*24*time.Hour + 2*time.Hour)
			},
			state: store.FindingFixPublished,
			reasons: []string{"no package list for bookworm-security (the security repository is not configured, or apt update has not run since it was added)",
				"apt lists 3 days old", "the configured package sources offer openssl 3.0.22-1~deb12u2 at most (libssl3), older than the fix"},
			cause: CauseOlderInSources,
		},
		"only in a NotAutomatic list": {
			change: func(in *DebianInput) {
				lists := append(slices.Clone(in.Apt.Lists), model.AptList{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, ModifiedAt: t0})
				in.Apt = NewApt(lists, offered("backports"))
			},
			state: store.FindingFixPublished,
			reasons: []string{"the configured package sources offer openssl 3.0.22-1~deb12u2 at most (libssl3), older than the fix",
				"a fixed version is in bookworm-backports, which apt installs from only on request or for packages installed from there"},
			cause: CauseOlderInSources,
		},
		// apt gives backports priority 100 (apt_preferences(5)): it upgrades
		// a package installed from there, not one whose installed version a
		// list of priority 500 offers (corrected 2026-12-16, seen on a
		// Hetzner Debian 12 image with bookworm-backports enabled).
		"fix only in backports, installed from the release": {
			change: func(in *DebianInput) {
				lists := append(slices.Clone(in.Apt.Lists), model.AptList{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, ButAutomaticUpgrades: true, ModifiedAt: t0})
				in.Apt = NewApt(lists, offered("backports"))
			},
			state: store.FindingFixPublished,
			reasons: []string{"the configured package sources offer openssl 3.0.22-1~deb12u2 at most (libssl3), older than the fix",
				"a fixed version is in bookworm-backports, which apt installs from only on request or for packages installed from there"},
			cause: CauseOlderInSources,
		},
		"fix in backports, installed from backports": {
			change: func(in *DebianInput) {
				lists := append(slices.Clone(in.Apt.Lists), model.AptList{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, ButAutomaticUpgrades: true, ModifiedAt: t0})
				in.Components = []store.Component{deb("libssl3", "amd64", "3.0.22-1~bpo12+1", "openssl", "3.0.22-1~bpo12+1")}
				in.Apt = NewApt(lists, []model.AvailablePackage{available("libssl3", "amd64",
					model.AvailableVersion{Version: "3.0.24-1~bpo12+1", Lists: []string{"backports"}},
					model.AvailableVersion{Version: "3.0.22-1~bpo12+1", Lists: []string{"backports"}},
					model.AvailableVersion{Version: "3.0.22-1~deb12u2", Lists: []string{"main"}})})
			},
			state: store.FindingFixAvailable,
		},
		"a list that failed to read": {
			change: func(in *DebianInput) {
				lists := slices.Clone(in.Apt.Lists)
				lists[2].Error = "truncated"
				in.Apt = NewApt(lists, offered("security"))
			},
			// Unreadable is not absent: the list may hold the fix, and the
			// repository is configured (ADR 0010, corrected 2026-12-08).
			state:   store.FindingFixPublished,
			reasons: []string{"apt candidate unknown: 1 package list could not be read (truncated)"},
			cause:   CauseListsUnreadable,
		},
		"not in any list": {
			state:   store.FindingFixPublished,
			reasons: []string{"not in the configured package sources: libssl3"},
			cause:   CauseNotInSources,
		},
		"candidate not comparable": {
			change: func(in *DebianInput) {
				in.Components = []store.Component{deb("libssl3", "amd64", "3.0.22-1~deb12u2", "openssl", "3.0.22+1")}
				in.Apt = NewApt(in.Apt.Lists, offered("security"))
			},
			state:   store.FindingFixPublished,
			reasons: []string{"candidate version not comparable: libssl3 3.0.23-1~deb12u1 (installed 3.0.22-1~deb12u2 from source version 3.0.22+1)"},
			cause:   CauseNotComparable,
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
			if n := len(c.reasons); n > 0 && FixCause(c.reasons[n-1]) != c.cause {
				t.Errorf("cause of %q: %q, want %q", c.reasons[n-1], FixCause(c.reasons[n-1]), c.cause)
			}
		})
	}
	if got := FixCause("something new"); got != CauseOther {
		t.Errorf("unknown reason: %q", got)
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
// apt-sources action (ADR 0010, decided 2026-12-08). A missing list is not
// a missing repository: the configured sources decide.
func TestAptIssues(t *testing.T) {
	lists := []model.AptList{
		{ID: "main", Codename: "bookworm", ModifiedAt: t0},
		{ID: "security", Codename: "bookworm-security", ModifiedAt: t0},
	}
	main := model.AptSource{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"}, Suites: []string{"bookworm", "bookworm-updates"}}
	sec := model.AptSource{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"}, Suites: []string{"bookworm-security"}}
	srcOnly := model.AptSource{File: "/etc/apt/sources.list", Types: []string{"deb-src"}, Suites: []string{"bookworm-security"}}
	broken := model.AptSource{File: "/etc/apt/sources.list.d/x.sources", Error: "parse: line 1"}
	in := func(lists []model.AptList, sources []model.AptSource, age time.Duration) DebianInput {
		return DebianInput{Release: "bookworm", Apt: NewApt(lists, nil), AptSources: sources, CollectedAt: t0.Add(age), MaxListAge: 48 * time.Hour}
	}
	notConfigured := store.AptIssue{Variant: store.AptAddSecurity, Suite: "bookworm-security",
		Reason: "security repository not configured (no source for bookworm-security)"}
	maybe := store.AptIssue{Variant: store.AptAddSecurity, Suite: "bookworm-security",
		Reason: "no package list for bookworm-security (the security repository is not configured, or apt update has not run since it was added)"}
	for name, c := range map[string]struct {
		in   DebianInput
		want []store.AptIssue
	}{
		"fine":                                     {in(lists, []model.AptSource{main, sec}, time.Hour), nil},
		"fine, sources unknown":                    {in(lists, nil, time.Hour), nil},
		"security not configured":                  {in(lists[:1], []model.AptSource{main}, time.Hour), []store.AptIssue{notConfigured}},
		"only deb-src for security":                {in(lists[:1], []model.AptSource{main, srcOnly}, time.Hour), []store.AptIssue{notConfigured}},
		"no sources at all, but lists":             {in(lists[:1], []model.AptSource{}, time.Hour), []store.AptIssue{notConfigured}},
		"sources unknown (older collector)":        {in(lists[:1], nil, time.Hour), []store.AptIssue{maybe}},
		"a sources file failed: not asserted":      {in(lists[:1], []model.AptSource{main, broken}, time.Hour), []store.AptIssue{maybe}},
		"a sources file failed, security is there": {in(lists[:1], []model.AptSource{broken, main, sec}, time.Hour), []store.AptIssue{refreshNoSecurityList}},
		"configured, no list: apt update":          {in(lists[:1], []model.AptSource{main, sec}, time.Hour), []store.AptIssue{refreshNoSecurityList}},
		"configured, no list, stale": {in(lists[:1], []model.AptSource{main, sec}, 9*24*time.Hour), []store.AptIssue{{Variant: store.AptRefresh,
			Reason: refreshNoSecurityList.Reason + "; apt lists 9 days old", Short: "no package list for bookworm-security, apt lists 9 days old"}}},
		// The demo images remove /var/lib/apt/lists after installing: the
		// sources are fine, apt update is the fix.
		"no lists at all": {in(nil, []model.AptSource{main, sec}, time.Hour), []store.AptIssue{{Variant: store.AptRefresh,
			Reason: "no package lists for bookworm (apt update has not run, or the lists were removed)", Short: "no package lists"}}},
		"no lists at all, sources unknown": {in(nil, nil, time.Hour), []store.AptIssue{{Variant: store.AptRefresh,
			Reason: "no package lists for bookworm (apt update has not run, or the lists were removed)", Short: "no package lists"}}},
		"no lists, security not configured": {in(nil, []model.AptSource{main}, time.Hour), []store.AptIssue{notConfigured, {Variant: store.AptRefresh,
			Reason: "no package lists for bookworm (apt update has not run, or the lists were removed)", Short: "no package lists"}}},
		"stale lists": {in(lists, []model.AptSource{main, sec}, 50*time.Hour), []store.AptIssue{{Variant: store.AptRefresh,
			Reason: "apt lists 2 days old", Short: "apt lists 2 days old"}}},
		"both": {in(lists[:1], []model.AptSource{main}, 9*24*time.Hour), []store.AptIssue{notConfigured,
			{Variant: store.AptRefresh, Reason: "apt lists 9 days old", Short: "apt lists 9 days old"}}},
		// A security mirror that stands still next to fresh lists (found
		// 2026-12-21): the security suite's age counts on its own.
		"security mirror stands still": {in(securityAged(10*24*time.Hour, time.Hour), []model.AptSource{main, sec}, 100*24*time.Hour),
			[]store.AptIssue{{Variant: store.AptRefresh, Reason: "bookworm-security lists 10 days old", Short: "security lists 10 days old"}}},
		"security stale, others stale too": {in(securityAged(10*24*time.Hour, 3*24*time.Hour), []model.AptSource{main, sec}, 100*24*time.Hour),
			[]store.AptIssue{{Variant: store.AptRefresh, Reason: "apt lists 3 days old; bookworm-security lists 10 days old",
				Short: "apt lists 3 days old, security lists 10 days old"}}},
		// Debian and Ubuntu publish security updates at least every few
		// days (largest gap 3 days in the 90 days before 2026-12-21): a
		// quiet week is not a stale mirror.
		"security quiet for 6 days": {in(securityAged(6*24*time.Hour, time.Hour), []model.AptSource{main, sec}, 100*24*time.Hour), nil},
		"security the newest: said once": {in(securityAged(9*24*time.Hour, 20*24*time.Hour), []model.AptSource{main, sec}, 100*24*time.Hour),
			[]store.AptIssue{{Variant: store.AptRefresh, Reason: "apt lists 9 days old", Short: "apt lists 9 days old"}}},
		"security list unreadable: it exists": {in([]model.AptList{lists[0], {ID: "security", Codename: "bookworm-security",
			ModifiedAt: t0, Error: "unsupported compression zst"}}, nil, time.Hour), nil},
		"aptsources failed: unknown, no cause": {DebianInput{Release: "bookworm", AptUnknown: AptUnknown}, nil},
		"no release yet":                       {DebianInput{Apt: NewApt(lists[:1], nil)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			if got := aptIssues(c.in); !slices.Equal(got, c.want) {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

// securityAged are the lists of a host scanned at t0+100 days whose
// security list is security old and whose updates list is updates old;
// main is 100 days old, as Debian's main between point releases.
func securityAged(security, updates time.Duration) []model.AptList {
	scanned := t0.Add(100 * 24 * time.Hour)
	return []model.AptList{
		{ID: "main", Codename: "bookworm", ModifiedAt: t0},
		{ID: "updates", Codename: "bookworm-updates", ModifiedAt: scanned.Add(-updates)},
		{ID: "security", Codename: "bookworm-security", ModifiedAt: scanned.Add(-security)},
	}
}

var refreshNoSecurityList = store.AptIssue{Variant: store.AptRefresh,
	Reason: "bookworm-security is configured, but apt has no package list for it (apt update has not run since it was added)",
	Short:  "no package list for bookworm-security"}

func TestUnreadable(t *testing.T) {
	ok := model.AptList{ID: "main", Codename: "bookworm"}
	zst := model.AptList{ID: "security", Codename: "bookworm-security", Error: "unsupported compression zst"}
	zstB := model.AptList{ID: "updates", Codename: "bookworm-updates", Error: "unsupported compression zst"}
	backports := model.AptList{ID: "backports", Codename: "bookworm-backports", NotAutomatic: true, Error: "truncated"}
	for _, c := range []struct {
		lists []model.AptList
		want  string
	}{
		{[]model.AptList{ok}, ""},
		{[]model.AptList{ok, backports}, ""}, // apt does not upgrade to it by default
		{[]model.AptList{ok, zst}, "1 package list could not be read (unsupported compression zst)"},
		{[]model.AptList{zst, zstB, ok}, "2 package lists could not be read (unsupported compression zst)"},
	} {
		if got := NewApt(c.lists, nil).Unreadable(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.lists, got, c.want)
		}
	}
}

// UnconfirmedCause sorts the reasons the matcher writes; the kernel's is
// checked by TestKernelOutcomes' expected text.
func TestUnconfirmedCause(t *testing.T) {
	in := baseInput()
	for status, want := range map[string]string{
		"undetermined": UnconfirmedUndetermined,
		"disputed?":    UnconfirmedTrackerStatus,
	} {
		f, _, _ := trackerFinding(in, adv("openssl", "CVE-2099-0001", status, ""))
		if got := UnconfirmedCause(f.Unconfirmed); got != want {
			t.Errorf("%s: %q → %q, want %q", status, f.Unconfirmed, got, want)
		}
	}
	f, _, _ := trackerFinding(in, adv("openssl", "CVE-2099-0001", "resolved", "not a version!"))
	if got := UnconfirmedCause(f.Unconfirmed); got != UnconfirmedFixedVersion {
		t.Errorf("fixed version: %q → %q", f.Unconfirmed, got)
	}
	bins := []store.Component{deb("libssl3", "amd64", "3.0.22-1~deb12u2", "openssl", "3.0.22:invalid")}
	o := evaluate(in, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"), bins, nil)
	if got := UnconfirmedCause(o.Finding.Unconfirmed); got != UnconfirmedInstalled {
		t.Errorf("installed version: %q → %q", o.Finding.Unconfirmed, got)
	}
	kernel := "the running kernel 6.15.0-custom is not from a Debian package; compared with the newest installed image linux-image-6.1.0-57-amd64 6.1.192-3"
	if got := UnconfirmedCause(kernel); got != UnconfirmedRunningKernel {
		t.Errorf("kernel: %q", got)
	}
	if got := UnconfirmedCause("something new"); got != CauseOther {
		t.Errorf("other: %q", got)
	}
}
