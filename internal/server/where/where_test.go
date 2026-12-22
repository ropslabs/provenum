package where

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/collect"
	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/declared"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestParse(t *testing.T) {
	tests := []struct {
		text string
		want Query
		err  string
	}{
		{"php", Query{Kind: KindName, Term: "php"}, ""},
		{" openssl  3.0.15 ", Query{Kind: KindName, Term: "openssl", Version: "3.0.15"}, ""},
		{"php*", Query{Kind: KindName, Term: "php*", Glob: true}, ""},
		{"nginx.service", Query{Kind: KindName, Term: "nginx.service"}, ""},
		{"cve-2024-4577", Query{Kind: KindCVE, Term: "CVE-2024-4577"}, ""},
		{"nginx:1.27*", Query{Kind: KindImage, Term: "nginx:1.27*", Glob: true}, ""},
		{"ghcr.io/org/app", Query{Kind: KindImage, Term: "ghcr.io/org/app"}, ""},
		{"sha256:abc123", Query{Kind: KindImage, Term: "sha256:abc123"}, ""},
		{"", Query{}, "search for a package"},
		{"a b c", Query{}, "one name"},
		{"*", Query{}, "nearly everything"},
		{"p*", Query{}, "nearly everything"},
		{"CVE-2024-4577 1.0", Query{}, "without a version"},
		{"openssl 3.0;rm", Query{}, "not a version"},
		{"php$", Query{}, "not a package"},
		{"php <8.3.11", Query{Kind: KindName, Term: "php", Version: "<8.3.11", Bounds: []declared.Bound{{Op: "<", Version: "8.3.11"}}}, ""},
		{"php >=8.1,<8.3.11", Query{Kind: KindName, Term: "php", Version: ">=8.1,<8.3.11",
			Bounds: []declared.Bound{{Op: ">=", Version: "8.1"}, {Op: "<", Version: "8.3.11"}}}, ""},
		{"php >=8.1 <= 8.3.11", Query{Kind: KindName, Term: "php", Version: ">=8.1,<=8.3.11",
			Bounds: []declared.Bound{{Op: ">=", Version: "8.1"}, {Op: "<=", Version: "8.3.11"}}}, ""},
		{"java <jdk-21.0.5+11", Query{Kind: KindName, Term: "java", Version: "<jdk-21.0.5+11",
			Bounds: []declared.Bound{{Op: "<", Version: "jdk-21.0.5+11"}}}, ""},
		{"java jdk8u432-b06", Query{Kind: KindName, Term: "java", Version: "jdk8u432-b06"}, ""},
		{"java ==1.8.0_432", Query{Kind: KindName, Term: "java", Version: "=1.8.0_432", Bounds: []declared.Bound{{Op: "=", Version: "1.8.0_432"}}}, ""},
		{"php >=8.1,8.3", Query{}, "an operator before each version"},
		{"php <latest", Query{}, "not a version"},
		{"php <", Query{}, "not a version"},
		{"php <1,<2,<3,<4,<5", Query{}, "or a range"},
		{"nginx:1.27 <2", Query{}, "without a version"},
		{"CVE-2024-4577 <1", Query{}, "without a version"},
	}
	for _, tt := range tests {
		got, err := Parse(tt.text)
		if tt.err != "" {
			if !errors.Is(err, ErrQuery) || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("Parse(%q) = %v, want error with %q", tt.text, err, tt.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", tt.text, got, err, tt.want)
		}
	}
}

func TestCompareVersion(t *testing.T) {
	tests := []struct{ installed, searched, want string }{
		{"3.0.15-1~deb12u1", "3.0.15", "="},
		{"3.0.16-1~deb12u1", "3.0.15", ">"},
		{"3.0.13-0ubuntu3.16", "3.0.15", "<"},
		{"3.0.15-1~deb12u1", "3.0.15-1~deb12u2", "<"},
		{"1:2.38.1-5+deb12u3", "2.38.1", "="},
		{"1:2.38.1-5+deb12u3", "1:2.38", ">"},
		{"3.0.15", "", ""},
	}
	for _, tt := range tests {
		if got := compareVersion(tt.installed, tt.searched); got != tt.want {
			t.Errorf("compareVersion(%s, %s) = %q, want %q", tt.installed, tt.searched, got, tt.want)
		}
	}
}

func TestImageRefs(t *testing.T) {
	tests := []struct {
		image, query string
		want         bool
	}{
		{"docker.io/library/nginx:1.27-bookworm", "nginx:1.27*", true},
		{"nginx:1.27-bookworm", "docker.io/library/nginx:1.27*", true},
		{"nginx:1.26", "nginx:1.27*", false},
		{"nginx", "nginx:latest", true},
		{"ghcr.io/org/app:2", "ghcr.io/org/app", true},
		{"ghcr.io/org/app:2", "ghcr.io/org/app:3", false},
		{"ghcr.io/org/nginx:2", "nginx:2", false},
	}
	for _, tt := range tests {
		q, err := Parse(tt.query)
		if err != nil {
			t.Fatal(err)
		}
		s := &search{q: q}
		if got := s.imageMatches(store.Workload{Image: tt.image}); got != tt.want {
			t.Errorf("%s matches %s = %v, want %v", tt.query, tt.image, got, tt.want)
		}
	}
}

// fleet is the actiontest fleet (four bookworm hosts), an Ubuntu host with
// two containers, and a host never scanned.
func fleet(t *testing.T) store.Store {
	t.Helper()
	return fleetWith(t, nil)
}

// fleetWith is fleet with the Ubuntu host's snapshot changed by edit.
func fleetWith(t *testing.T, edit func(*model.Snapshot)) store.Store {
	t.Helper()
	ctx := t.Context()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if _, err := actiontest.Seed(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	in := ingest.New(st, log, ingest.Options{Now: clock})
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ubuntu-01", "new-01"} {
		h := store.Host{ID: "id-" + name, Name: name, Address: name + ".example.test", Port: 22, User: "provenum",
			Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateHost(ctx, h, store.AuditEntry{Actor: "test", Action: "host.create", At: now}); err != nil {
			t.Fatal(err)
		}
	}
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	pkg := func(name, src, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: src, SourceVersion: version, Status: "installed"}
	}
	snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: now,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("systemd"), ok("procmaps"), ok("containers.docker"), ok("containerpkgs")},
		Host: &model.Host{Hostname: "ubuntu-01", OS: &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble",
			PrettyName: "Ubuntu 24.04.1 LTS"}},
		Packages: []model.Package{pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.4"), pkg("php8.3-cli", "php8.3", "8.3.6-0ubuntu0.24.04.2")},
		Units: []model.Unit{{Name: "nginx.service", Type: "service", LoadState: "loaded", ActiveState: "active", SubState: "running",
			Package: "nginx:amd64"}},
		Containers: []model.Container{
			{ID: "c1", Name: "web", Runtime: "docker", Image: "docker.io/library/nginx:1.27-bookworm", ImageID: "sha256:1111aaaa",
				State: "running", Compose: &model.Compose{Project: "shop", Service: "web"},
				Inventory: &model.ContainerInventory{Status: model.StatusOK,
					OS:       &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"},
					Packages: []model.Package{pkg("libssl3", "openssl", "3.0.15-1~deb12u1"), pkg("nginx", "nginx", "1.27.3-1~bookworm")}}},
			{ID: "c2", Name: "cache", Runtime: "docker", Image: "redis:7", ImageID: "sha256:2222bbbb", State: "running",
				Inventory: &model.ContainerInventory{Status: model.StatusFailed, Error: "no package database"}},
		},
		Processes: []model.ProcessGroup{
			{Kind: model.WorkloadOther, Command: "php-fpm8.3", Processes: 3, PackageIndex: "ok",
				InUse: []model.InUsePackage{{Package: "php8.3-cli:amd64"}, {Package: "libssl3t64:amd64"}}},
		},
	}
	if edit != nil {
		edit(&snap)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Ingest(ctx, "id-ubuntu-01", raw, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordScan(ctx, store.ScanRun{HostID: "id-ubuntu-01", Trigger: "manual", StartedAt: now, FinishedAt: now, Status: "ok"},
		&store.Snapshot{HostID: "id-ubuntu-01", CollectedAt: now, ReceivedAt: now, JSON: raw}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Host(ctx, "id-ubuntu-01"); err != nil {
		t.Fatal(err)
	}
	return st
}

func run(t *testing.T, st store.Store, text string) Result {
	t.Helper()
	q, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Search(context.Background(), st, q, text)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// lines renders matches as "host[/container] what name: state" for
// comparison.
func lines(r Result) []string {
	var out []string
	for _, m := range r.Matches {
		l := m.Host
		if m.Container != "" {
			l += "/" + m.Container
		}
		l += " " + m.What + " " + m.Name
		if m.State != "" {
			l += ": " + m.State
		}
		out = append(out, l)
	}
	return out
}

func unknown(r Result) map[string][]string {
	out := map[string][]string{}
	for _, u := range r.Unknown {
		out[u.Reason] = u.Where
	}
	return out
}

func TestSearchPackage(t *testing.T) {
	st := fleet(t)
	r := run(t, st, "libssl3 3.0.15")
	// ubuntu-01 has libssl3t64, the 64-bit time_t name of libssl3: found
	// (demo, 2026-12-20).
	want := []string{"app-01 package openssl", "db-01 package openssl", "ubuntu-01 package openssl", "ubuntu-01/web package openssl",
		"web-01 package openssl", "web-02 package openssl"}
	if got := lines(r); !slices.Equal(got, want) {
		t.Fatalf("matches:\n got %q\nwant %q", got, want)
	}
	if r.Hosts != 6 || r.NotInstalled != 0 {
		t.Errorf("hosts %d, not installed %d", r.Hosts, r.NotInstalled)
	}
	if u := unknown(r); !slices.Equal(u[reasonNeverScanned], []string{"new-01"}) ||
		!slices.Equal(u[reasonContainerPkgs+": no package database"], []string{"ubuntu-01/cache"}) {
		t.Errorf("unknown: %+v", r.Unknown)
	}
	byHost := map[string]Match{}
	for _, m := range r.Matches {
		byHost[m.Host+"/"+m.Container] = m
	}
	web := byHost["web-01/"]
	if web.InUse != UseYes || !slices.Equal(web.UsedBy, []string{"nginx.service"}) || web.Compare != ">" ||
		web.Version != actiontest.OpenSSLOld || len(web.Packages) != 1 || web.Packages[0].Name != "libssl3" ||
		web.Fix != "1 open advisory: fix installable for 1" {
		t.Errorf("web-01: %+v", web)
	}
	if m := byHost["web-02/"]; m.InUse != UseNo || m.UseNote != noteNotInUse {
		t.Errorf("web-02: %+v", m)
	}
	if m := byHost["db-01/"]; m.Fix != "1 open advisory: fix not installable for 1" || len(m.Actions) != 1 ||
		m.Actions[0].For != "fix not installable for 1" || m.Actions[0].ID != store.ActionID("apt-sources:add-security:id-db-01") {
		t.Errorf("db-01: %+v", m)
	}
	if !strings.Contains(web.Fix, web.Actions[0].For) || web.Actions[0].ID != store.ActionID("package-upgrade:Debian:bookworm:openssl") {
		t.Errorf("web-01 action: %+v", web.Actions)
	}
	if r.Answer != nil {
		t.Errorf("answer for a name: %+v", r.Answer)
	}
	if m := byHost["ubuntu-01/web"]; m.Image != "docker.io/library/nginx:1.27-bookworm" || m.InUse != UseUnknown || m.Compare != "=" ||
		m.Fix != "1 open advisory: fixed in Debian for 1 (pull or rebuild the image)" {
		t.Errorf("container: %+v", m)
	}

	// A plain name also finds versioned names; Ubuntu is not assessed
	// without Canonical's data.
	r = run(t, st, "php")
	if got := lines(r); !slices.Equal(got, []string{"ubuntu-01 package php8.3"}) {
		t.Fatalf("php: %q", got)
	}
	if m := r.Matches[0]; m.InUse != UseYes || !slices.Equal(m.UsedBy, []string{"php-fpm8.3"}) ||
		m.Fix != "not assessed: vulnerability data not loaded yet" {
		t.Errorf("php8.3: %+v", m)
	}
	if r.NotInstalled != 4 {
		t.Errorf("php not installed: %d", r.NotInstalled)
	}
	// Processes outside units, by name.
	r = run(t, st, "php-fpm*")
	if got := lines(r); !slices.Equal(got, []string{"ubuntu-01 process php-fpm8.3"}) || r.Matches[0].Detail != "maps files of libssl3t64, php8.3-cli" {
		t.Fatalf("php-fpm*: %q %+v", got, r.Matches)
	}
}

func TestSearchImageAndUnit(t *testing.T) {
	st := fleet(t)
	r := run(t, st, "nginx")
	want := []string{"ubuntu-01 unit nginx.service", "ubuntu-01/web package nginx",
		"ubuntu-01/web image docker.io/library/nginx:1.27-bookworm"}
	if got := lines(r); !slices.Equal(got, want) {
		t.Fatalf("nginx:\n got %q\nwant %q", got, want)
	}
	if m := r.Matches[2]; m.InUse != UseYes || m.Detail != "compose shop/web · base debian 12 · image sha256:1111aaaa" {
		t.Errorf("image: %+v", m)
	}
	for _, q := range []string{"nginx:1.27*", "sha256:1111", "docker.io/library/nginx"} {
		if got := lines(run(t, st, q)); !slices.Equal(got, want[2:]) {
			t.Errorf("%s: %q", q, got)
		}
	}
	if got := lines(run(t, st, "redis:6")); got != nil {
		t.Errorf("redis:6: %q", got)
	}
}

func TestSearchCVE(t *testing.T) {
	st := fleet(t)
	tests := []struct {
		cve   string
		want  []string
		check func(t *testing.T, r Result)
	}{
		{actiontest.OpenSSLCVE, []string{"app-01 package openssl: " + StateFixNotInstallable, "db-01 package openssl: " + StateFixNotInstallable,
			"ubuntu-01 package openssl: " + StateUnknown, "ubuntu-01/web package openssl: " + StateFixImage, "web-01 package openssl: " + StateFixInstallable,
			"web-02 package openssl: " + StateFixInstallable}, func(t *testing.T, r Result) {
			if r.CVE.EPSS == nil || r.CVE.EPSS.Score != 0.62 || r.CVE.KEV != nil || len(r.CVE.Debian) != 1 {
				t.Errorf("cve: %+v", r.CVE)
			}
			if m := r.Matches[4]; m.Detail != "installed "+actiontest.OpenSSLOld+", fixed in "+actiontest.OpenSSLFix+"; apt offers "+actiontest.OpenSSLFix ||
				m.InUse != UseYes {
				t.Errorf("web-01: %+v", m)
			}
			if m := r.Matches[2]; m.Detail != "no advisory data: Canonical's OSV data has not been imported yet" {
				t.Errorf("ubuntu-01: %+v", m)
			}
			if r.NotInstalled != 0 {
				t.Errorf("not installed %d", r.NotInstalled)
			}
			wantAnswer(t, r, AnswerAction, "Action needed on 4 hosts and 1 container: fix installable on 2, fix not installable on 2, "+
				"pull or rebuild the image (fixed in Debian) on 1 container · unknown on 2 hosts and 1 container")
			// Linked to the action that installs the fix, and on db-01 to
			// the one that makes it installable; app-01's cause is unknown
			// (aptsources failed), so it has none.
			upgrade := store.ActionID("package-upgrade:Debian:bookworm:openssl")
			for i, want := range map[int]string{0: "", 1: store.ActionID("apt-sources:add-security:id-db-01"), 4: upgrade, 5: upgrade} {
				m := r.Matches[i]
				if want == "" {
					if len(m.Actions) != 0 {
						t.Errorf("%s: %+v", m.Host, m.Actions)
					}
					continue
				}
				if len(m.Actions) != 1 || m.Actions[0].ID != want || m.Actions[0].For != m.State || m.Actions[0].Title == "" {
					t.Errorf("%s: %+v, want %s", m.Host, m.Actions, want)
				}
			}
		}},
		{actiontest.OpenSSLBackport, []string{"app-01 package openssl: " + StateFixed, "db-01 package openssl: " + StateFixed,
			"ubuntu-01 package openssl: " + StateUnknown, "ubuntu-01/web package openssl: " + StateFixed, "web-01 package openssl: " + StateFixed, "web-02 package openssl: " + StateFixed},
			func(t *testing.T, r Result) {
				if d := r.Matches[0].Detail; d != "fixed in "+actiontest.OpenSSLBackportFix+" (Debian backport to bookworm); installed "+actiontest.OpenSSLOld {
					t.Errorf("detail %q", d)
				}
				// Unknown is never "no action needed".
				wantAnswer(t, r, AnswerOpen, "No action needed on 4 hosts and 1 container: fixed · unknown on 2 hosts and 1 container")
			}},
		{actiontest.OpenSSLNotAffected, []string{"app-01 package openssl: " + StateNotAffected, "db-01 package openssl: " + StateNotAffected,
			"ubuntu-01 package openssl: " + StateUnknown, "ubuntu-01/web package openssl: " + StateNotAffected, "web-01 package openssl: " + StateNotAffected,
			"web-02 package openssl: " + StateNotAffected}, func(t *testing.T, r Result) {
			wantAnswer(t, r, AnswerOpen, "No action needed on 4 hosts and 1 container: not affected · unknown on 2 hosts and 1 container")
		}},
		{actiontest.LibxmlUndetermined, []string{"app-01 package libxml2: " + StateUnconfirmed, "db-01 package libxml2: " + StateUnconfirmed,
			"web-01 package libxml2: " + StateUnconfirmed, "web-02 package libxml2: " + StateUnconfirmed}, func(t *testing.T, r Result) {
			// Ubuntu without libxml2: Debian's data does not say which of its
			// packages hold the CVE, so never "not installed".
			if r.NotInstalled != 0 || !slices.Equal(unknown(r)["vulnerability data not loaded yet"], []string{"ubuntu-01"}) {
				t.Errorf("not installed %d, unknown %+v", r.NotInstalled, r.Unknown)
			}
			wantAnswer(t, r, AnswerOpen, "Cannot tell yet: unconfirmed on 4, unknown on 2 hosts and 1 container")
		}},
		{actiontest.LibxmlKEV, []string{"app-01 package libxml2: " + StateNoFix, "db-01 package libxml2: " + StateNoFix,
			"web-01 package libxml2: " + StateNoFix, "web-02 package libxml2: " + StateNoFix}, func(t *testing.T, r Result) {
			if r.CVE.KEV == nil || r.CVE.KEV.DateAdded != "2099-01-15" || !r.CVE.KEV.Ransomware {
				t.Errorf("kev: %+v", r.CVE.KEV)
			}
			// In KEV: mitigate, though there is no fix.
			wantAnswer(t, r, AnswerAction, "Action needed on 4 hosts: mitigate (no fix yet) · unknown on 2 hosts and 1 container")
			if m := r.Matches[0]; !m.Mitigate || m.Detail != "Debian has no fix yet; mitigate: in CISA KEV" {
				t.Errorf("app-01: %+v", m)
			}
		}},
		// In KEV, but Debian rates it unimportant and has no fix: to check,
		// as the summary counts it (ADR 0010), never "mitigate" (seen on the
		// test VMs with CVE-2026-123158 in OpenSSH).
		{actiontest.LibxmlKEVMinor, []string{"app-01 package libxml2: " + StateUnconfirmed, "db-01 package libxml2: " + StateUnconfirmed,
			"web-01 package libxml2: " + StateUnconfirmed, "web-02 package libxml2: " + StateUnconfirmed}, func(t *testing.T, r Result) {
			wantAnswer(t, r, AnswerOpen, "Cannot tell yet: unconfirmed on 4, unknown on 2 hosts and 1 container")
			if m := r.Matches[0]; m.Mitigate || m.Detail != actions.KEVUnimportant {
				t.Errorf("app-01: %+v", m)
			}
		}},
		// No fix, not in KEV, not watched: neither action needed nor not.
		{actiontest.LibxmlMinor, []string{"app-01 package libxml2: " + StateNoFix, "db-01 package libxml2: " + StateNoFix,
			"web-01 package libxml2: " + StateNoFix, "web-02 package libxml2: " + StateNoFix}, func(t *testing.T, r Result) {
			wantAnswer(t, r, AnswerNoFix, "No fix yet on 4 hosts · unknown on 2 hosts and 1 container")
			if m := r.Matches[0]; m.Mitigate || m.Detail != "Debian has no fix yet" {
				t.Errorf("app-01: %+v", m)
			}
		}},
		{"CVE-2099-9999", nil, func(t *testing.T, r Result) {
			// The Debian container too; the Ubuntu host is not matched.
			if len(r.CVE.Debian) != 0 || len(unknown(r)["Debian's tracker does not list CVE-2099-9999"]) != 6 ||
				!slices.Equal(unknown(r)["vulnerability data not loaded yet"], []string{"ubuntu-01"}) {
				t.Errorf("untracked: %+v", r.Unknown)
			}
			wantAnswer(t, r, AnswerOpen, "Cannot tell yet: unknown on 6 hosts and 2 containers")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.cve, func(t *testing.T) {
			r := run(t, st, strings.ToLower(tt.cve))
			if got := lines(r); !slices.Equal(got, tt.want) {
				t.Fatalf("matches:\n got %q\nwant %q", got, tt.want)
			}
			for _, m := range r.Matches {
				if m.State == "" || m.Detail == "" {
					t.Errorf("blank state: %+v", m)
				}
			}
			if tt.check != nil {
				tt.check(t, r)
			}
		})
	}
}

// A watched package without a fix: mitigate.
func TestSearchCVEWatched(t *testing.T) {
	st := fleet(t)
	audit := func(e store.WatchEntry) store.AuditEntry {
		return store.AuditEntry{Actor: "test", Action: "watch.add", Target: e.Value, At: time.Now()}
	}
	if _, err := st.AddWatch(t.Context(), store.WatchEntry{Kind: store.WatchPackage, Value: "libxml*", AddedBy: "test", AddedAt: time.Now()}, audit); err != nil {
		t.Fatal(err)
	}
	r := run(t, st, actiontest.LibxmlMinor)
	wantAnswer(t, r, AnswerAction, "Action needed on 4 hosts: mitigate (no fix yet) · unknown on 2 hosts and 1 container")
	if m := r.Matches[0]; !m.Mitigate || m.Detail != "Debian has no fix yet; mitigate: on the watchlist (package libxml*)" {
		t.Errorf("app-01: %+v", m)
	}
}

// A finding without a fix in a container of a watched image: mitigate;
// the same finding on a host or in another image: not.
func TestMitigateWatchedImage(t *testing.T) {
	s := &search{res: &Result{}, watch: actions.NewWatchlist([]store.WatchEntry{{ID: 1, Kind: store.WatchImage, Value: "php:*"}})}
	f := store.Finding{Source: "zlib", Advisory: "CVE-2099-0001", State: store.FindingAffected, Scope: 7}
	php := store.HostWorkload{Workload: store.Workload{ID: 7, Image: "docker.io/library/php:8.2-apache"}}
	if got := s.mitigate(f, &php); got != "on the watchlist (image php:*)" {
		t.Errorf("in php:8.2-apache: %q", got)
	}
	nginx := store.HostWorkload{Workload: store.Workload{ID: 7, Image: "nginx:1.27"}}
	if got := s.mitigate(f, &nginx); got != "" {
		t.Errorf("in nginx: %q", got)
	}
	f.Scope = 0
	if got := s.mitigate(f, nil); got != "" {
		t.Errorf("on a host: %q", got)
	}
}

func wantAnswer(t *testing.T, r Result, level, text string) {
	t.Helper()
	if r.Answer == nil || r.Answer.Level != level || r.Answer.Text != text {
		t.Errorf("answer %+v, want %s %q", r.Answer, level, text)
	}
}

func TestAnswer(t *testing.T) {
	m := func(host, container, state string) Match {
		return Match{Host: host, Container: container, State: state}
	}
	tests := []struct {
		name  string
		r     Result
		level string
		text  string
	}{
		{"fine", Result{Matches: []Match{m("a", "", StateFixed), m("b", "", StateNotAffected)}, NotInstalled: 3},
			AnswerNone, "No action needed on 5 hosts: not affected on 1, fixed on 1, not installed on 3"},
		{"not installed anywhere", Result{NotInstalled: 2}, AnswerNone, "No action needed on 2 hosts: not installed"},
		{"no hosts", Result{}, AnswerNone, "No hosts to search"},
		// A host counts with its most urgent state: one unknown package
		// keeps it from "fixed".
		{"worst per host", Result{Matches: []Match{m("a", "", StateFixed), m("a", "", StateUnknown), m("b", "", StateFixed)}},
			AnswerOpen, "No action needed on 1 host: fixed · unknown on 1"},
		// "No action needed" names the hosts and containers it covers,
		// never the fleet while some are unknown (drill 2026-12-17).
		{"scoped", Result{Matches: []Match{m("a", "", StateFixed), m("a", "web", StateNotAffected), m("a", "db", StateUnknown), m("b", "", StateUnconfirmed)},
			NotInstalled: 2},
			AnswerOpen, "No action needed on 3 hosts and 1 container: not affected on 1 container, fixed on 1, not installed on 2 · unconfirmed on 1, unknown on 1 container"},
		{"restart", Result{Matches: []Match{m("a", "", StateRestartNeeded), m("a", "", StateFixed), m("b", "", StateRebootNeeded)},
			Unknown: []UnknownGroup{{Reason: "x", Where: []string{"c", "a/db"}}}},
			AnswerAction, "Action needed on 2 hosts: reboot needed on 1, restart needed on 1 · unknown on 1 host and 1 container"},
		{"containers", Result{Matches: []Match{m("a", "web", StateFixInstallable), m("a", "", StateFixed)}},
			AnswerAction, "Action needed on 1 container: fix installable · fixed on 1"},
		{"no fix", Result{Matches: []Match{m("a", "", StateNoFix), m("b", "", StateFixed)}, NotInstalled: 1},
			AnswerNoFix, "No fix yet on 1 host · fixed on 1, not installed on 1"},
		{"no fix and unknown", Result{Matches: []Match{m("a", "", StateNoFix), m("b", "", StateUnknown)}},
			AnswerNoFix, "No fix yet on 1 host · unknown on 1"},
		{"mitigate", Result{Matches: []Match{{Host: "a", State: StateNoFix, Mitigate: true}, m("b", "", StateNoFix), m("c", "", StateFixInstallable)}},
			AnswerAction, "Action needed on 2 hosts: fix installable on 1, mitigate (no fix yet) on 1 · no fix yet on 1 host"},
		{"new state", Result{Matches: []Match{m("a", "", "something new")}}, AnswerOpen, "Cannot tell yet: unknown on 1"},
	}
	for _, tt := range tests {
		got := answer(&tt.r)
		if got.Level != tt.level || got.Text != tt.text {
			t.Errorf("%s: %+v, want %s %q", tt.name, got, tt.level, tt.text)
		}
	}
}

// A package from another repository is not assessed: the package search
// names its origin, a CVE search gives it the state "not from Debian",
// counted on its own in the answer (ADR 0015, section 2).
func TestSearchNotFromDebian(t *testing.T) {
	st, ok := fleet(t).(*store.SQLite)
	if !ok {
		t.Fatal("fleet is not SQLite")
	}
	ctx := t.Context()
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	h := store.Host{ID: "id-edge-01", Name: "edge-01", Address: "edge-01.example.test", Port: 22, User: "provenum",
		Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateHost(ctx, h, store.AuditEntry{Actor: "test", Action: "host.create", At: now}); err != nil {
		t.Fatal(err)
	}
	run1 := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: now,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{run1("osrelease"), run1("dpkg"), run1("aptsources"), run1("procmaps")},
		Host: &model.Host{Hostname: "edge-01", OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm",
			PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		Packages: []model.Package{{Name: "libxml2", Arch: "amd64", Version: "2.12.7-1~bookworm1", SourceName: "libxml2",
			SourceVersion: "2.12.7-1~bookworm1", Status: "installed", Want: "install"},
			{Name: "libssl3", Arch: "amd64", Version: "3.5.4-1~bpo12+1", SourceName: "openssl",
				SourceVersion: "3.5.4-1~bpo12+1", Status: "installed", Want: "install"}},
		AptLists: []model.AptList{{ID: "main", Origin: "Debian", Codename: "bookworm", ModifiedAt: now.Add(-time.Hour)}},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	if _, err := ingest.New(st, log, ingest.Options{Now: clock}).Ingest(ctx, h.ID, raw, now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordScan(ctx, store.ScanRun{HostID: h.ID, Trigger: "manual", StartedAt: now, FinishedAt: now, Status: "ok"},
		&store.Snapshot{HostID: h.ID, CollectedAt: now, ReceivedAt: now, JSON: raw}); err != nil {
		t.Fatal(err)
	}
	m, err := match.New(st, log, match.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Host(ctx, h.ID); err != nil {
		t.Fatal(err)
	}

	from := "from another repository (version marker ~bookworm1)"
	var edge *Match
	r := run(t, st, "libxml2")
	for i := range r.Matches {
		if r.Matches[i].Host == "edge-01" {
			edge = &r.Matches[i]
		}
	}
	if edge == nil || len(edge.Packages) != 1 || edge.Packages[0].Origin != match.OtherRepository ||
		edge.Packages[0].OriginBasis != "version marker ~bookworm1" || edge.Fix != "not from Debian, not assessed: "+from ||
		len(edge.Actions) != 0 {
		t.Fatalf("edge-01: %+v", edge)
	}
	if !slices.Contains(r.Limits, limitOrigin) {
		t.Errorf("limits: %q", r.Limits)
	}

	r = run(t, st, actiontest.LibxmlKEV)
	edge = nil
	for i := range r.Matches {
		if r.Matches[i].Host == "edge-01" {
			edge = &r.Matches[i]
		}
	}
	if edge == nil || edge.State != StateNotDebian || edge.Detail != from+": Debian's data does not apply" {
		t.Fatalf("edge-01: %+v", edge)
	}
	if r.Answer == nil || !strings.Contains(r.Answer.Text, "not from Debian (not assessed) on 1") || r.Answer.Level != AnswerAction {
		t.Errorf("answer: %+v", r.Answer)
	}

	// Debian's backports: an origin of their own, named as such.
	r = run(t, st, "libssl3")
	edge = nil
	for i := range r.Matches {
		if r.Matches[i].Host == "edge-01" {
			edge = &r.Matches[i]
		}
	}
	if edge == nil || edge.Packages[0].Origin != match.Backports || edge.Packages[0].OriginKind != store.OriginBackports ||
		edge.Fix != "Debian backports (no security support), not assessed: version marker ~bpo12" {
		t.Fatalf("edge-01 libssl3: %+v", edge)
	}
	r = run(t, st, actiontest.OpenSSLCVE)
	edge = nil
	for i := range r.Matches {
		if r.Matches[i].Host == "edge-01" {
			edge = &r.Matches[i]
		}
	}
	if edge == nil || edge.State != StateBackports ||
		edge.Detail != "version marker ~bpo12: Debian's security support and the release's data do not cover backports" {
		t.Fatalf("edge-01 %s: %+v", actiontest.OpenSSLCVE, edge)
	}
	if r.Answer == nil || !strings.Contains(r.Answer.Text, "Debian backports (no security support, not assessed) on 1") {
		t.Errorf("answer: %+v", r.Answer)
	}
}

// TestSearchDeclared: versions the images declare (ROADMAP M4 step 2.6) are
// found by their software's names, compared by upstream's rules, and a
// version range says per host and container whether it applies.
func TestSearchDeclared(t *testing.T) {
	st := fleet(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	h := store.Host{ID: "id-docker-01", Name: "docker-01", Address: "docker-01.example.test", Port: 22, User: "provenum",
		Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateHost(ctx, h, store.AuditEntry{Actor: "test", Action: "host.create", At: now}); err != nil {
		t.Fatal(err)
	}
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	env := func(k, v string) model.ImageMeta { return model.ImageMeta{Kind: model.ImageMetaEnv, Key: k, Value: v} }
	inv := func(pkgs ...model.Package) *model.ContainerInventory {
		return &model.ContainerInventory{Status: model.StatusOK, OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"},
			Packages: pkgs}
	}
	pkg := func(name, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: name, SourceVersion: version, Status: "installed"}
	}
	snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: now,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("containers.docker"), ok("containerpkgs")},
		Host: &model.Host{Hostname: "docker-01", OS: &model.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm",
			PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		Packages: []model.Package{pkg("zlib1g", "1:1.2.13.dfsg-1")},
		Containers: []model.Container{
			{ID: "d1", Name: "app", Runtime: "docker", Image: "php:8.3-apache", ImageID: "sha256:3333", State: "running",
				ImageMeta: []model.ImageMeta{env("PHP_VERSION", "8.3.10")}, Inventory: inv(pkg("libssl3", "3.0.15-1~deb12u1"))},
			{ID: "d2", Name: "legacy", Runtime: "docker", Image: "php:8.1-fpm", ImageID: "sha256:4444", State: "running",
				ImageMeta: []model.ImageMeta{env("PHP_VERSION", "8.1.31")}, Inventory: inv(pkg("libssl3", "3.0.15-1~deb12u1"))},
			{ID: "d3", Name: "old", Runtime: "docker", Image: "php:7.4", ImageID: "sha256:5555", State: "running",
				Inventory: inv(pkg("libssl3", "3.0.15-1~deb12u1"))},
			{ID: "d4", Name: "api", Runtime: "docker", Image: "ghcr.io/org/api:2", ImageID: "sha256:6666", State: "running",
				ImageMeta: []model.ImageMeta{env("NODE_VERSION", "22.11.0")}, Inventory: inv(pkg("libssl3", "3.0.15-1~deb12u1"))},
			{ID: "d5", Name: "tomcat", Runtime: "docker", Image: "tomcat:10.1", ImageID: "sha256:7777", State: "exited",
				ImageMeta: []model.ImageMeta{env("JAVA_VERSION", "jdk-21.0.5+11"), env("TOMCAT_VERSION", "10.1.34")}},
			{ID: "d6", Name: "proxy", Runtime: "docker", Image: "nginx:1.30.4", ImageID: "sha256:8888", State: "running",
				ImageMeta: []model.ImageMeta{env("NGINX_VERSION", "1.30.4")}, Inventory: inv(pkg("nginx", "1.30.4-1~bookworm"))},
			{ID: "d7", Name: "db", Runtime: "docker", Image: "postgres:17.10-bookworm", ImageID: "sha256:9999", State: "running",
				ImageMeta: []model.ImageMeta{env("PG_VERSION", "17.10-1.pgdg12+1")}, Inventory: inv(pkg("postgresql-17", "17.10-1.pgdg12+1"))},
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }
	if _, err := ingest.New(st, log, ingest.Options{Now: clock}).Ingest(ctx, h.ID, raw, now); err != nil {
		t.Fatal(err)
	}

	find := func(r Result, container, what string) *Match {
		for i := range r.Matches {
			if m := &r.Matches[i]; m.Host == "docker-01" && m.Container == container && m.What == what {
				return m
			}
		}
		return nil
	}
	inRange := func(m *Match) string {
		switch {
		case m == nil:
			return "no match"
		case m.InRange == nil:
			return "not known"
		case *m.InRange:
			return "in"
		}
		return "outside"
	}

	r := run(t, st, "php")
	app := find(r, "app", WhatDeclared)
	if app == nil || app.Name != "php" || app.Version != "8.3.10" || app.Source != "PHP_VERSION" || app.InUse != UseYes ||
		!strings.HasPrefix(app.Detail, "image php:8.3-apache") || !strings.Contains(app.Basis, "not confirmed by the distributor") {
		t.Fatalf("app: %+v", app)
	}
	if find(r, "app", WhatImage) != nil {
		t.Error("app named twice: declared and image")
	}
	if old := find(r, "old", WhatImage); old == nil || old.Version != "" {
		t.Errorf("old (no declaration): %+v", old)
	}
	if !slices.Contains(r.Limits, limitDeclared) {
		t.Errorf("limits: %q", r.Limits)
	}

	r = run(t, st, "php <8.3.11")
	for c, want := range map[string]string{"app": "in", "legacy": "in"} {
		if got := inRange(find(r, c, WhatDeclared)); got != want {
			t.Errorf("php <8.3.11 %s: %s, want %s", c, got, want)
		}
	}
	if got := inRange(find(r, "old", WhatImage)); got != "not known" {
		t.Errorf("old: %s", got)
	}
	// ubuntu-01's php8.3 8.3.6-0ubuntu0.24.04.2 by Debian's rules: in.
	if r.Range == nil || r.Range.Level != RangeIn ||
		!strings.HasPrefix(r.Range.Text, "In range on 1 host and 2 containers · version not known on 1 container") {
		t.Errorf("range: %+v", r.Range)
	}

	r = run(t, st, "php >=8.2,<8.3.11")
	if got := inRange(find(r, "legacy", WhatDeclared)); got != "outside" {
		t.Errorf("legacy in >=8.2,<8.3.11: %s", got)
	}
	if got := inRange(find(r, "app", WhatDeclared)); got != "in" {
		t.Errorf("app in >=8.2,<8.3.11: %s", got)
	}

	r = run(t, st, "php 8.3.10")
	if a, l := find(r, "app", WhatDeclared), find(r, "legacy", WhatDeclared); a == nil || a.Compare != "=" || l == nil || l.Compare != "<" {
		t.Errorf("compare: %+v %+v", a, l)
	}

	// Java: Temurin's jdk-21.0.5+11, the build compared only when searched.
	for q, want := range map[string]string{"java <21.0.6": "in", "java <jdk-21.0.5+11": "outside", "java <=21.0.5": "in",
		"java >21.0.5+10": "in", "openjdk <22": "in"} {
		tc := find(run(t, st, q), "tomcat", WhatDeclared)
		if got := inRange(tc); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
		if tc != nil && tc.InUse != UseNo {
			t.Errorf("%s: a stopped container is not in use: %+v", q, tc)
		}
	}
	r = run(t, st, "tomcat")
	if find(r, "tomcat", WhatDeclared) == nil || find(r, "tomcat", WhatImage) != nil {
		t.Errorf("tomcat: %v", lines(r))
	}
	if got := inRange(find(run(t, st, "nodejs >=22"), "api", WhatDeclared)); got != "in" {
		t.Errorf("nodejs >=22: %s", got)
	}

	// nginx: the package list has it, so the declaration is not shown again.
	r = run(t, st, "nginx <1.30.5")
	if find(r, "proxy", WhatDeclared) != nil {
		t.Errorf("proxy declared shown next to its package: %v", lines(r))
	}
	if got := inRange(find(r, "proxy", WhatPackage)); got != "in" {
		t.Errorf("proxy package: %s", got)
	}
	// The whole package list counts, not only what the term matched:
	// "postgres" does not match postgresql-17, which still holds it.
	r = run(t, st, "postgres")
	if find(r, "db", WhatDeclared) != nil || find(r, "db", WhatImage) == nil {
		t.Errorf("postgres: %v", lines(r))
	}
}

// A binary package name finds its t64 name, the 64-bit time_t rename of
// Debian 13 and Ubuntu 24.04 (demo, 2026-12-20): libssl3 on the real
// Ubuntu 24.04 package list (testdata/rootfs/ubuntu-24.04) is libssl3t64,
// so the host has it, never "not installed". libssl3t64-dev would not be.
func TestSearchT64(t *testing.T) {
	f, err := os.Open("../../../testdata/rootfs/ubuntu-24.04/var/lib/dpkg/status")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	pkgs, err := collect.ParseDpkgStatus(f, false, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(pkgs, func(p model.Package) bool { return p.Name == "libssl3t64" }) {
		t.Fatal("fixture without libssl3t64")
	}
	st := fleetWith(t, func(s *model.Snapshot) { s.Packages, s.Containers = pkgs, nil })
	for _, q := range []string{"libssl3", "libssl", "libssl3t64"} {
		r := run(t, st, q)
		var m *Match
		for i := range r.Matches {
			if r.Matches[i].Host == "ubuntu-01" && r.Matches[i].Container == "" {
				m = &r.Matches[i]
			}
		}
		if m == nil || m.Name != "openssl" || !slices.ContainsFunc(m.Packages, func(p Package) bool { return p.Name == "libssl3t64" }) ||
			m.Distribution != "Ubuntu" {
			t.Errorf("%s on ubuntu-01: %+v", q, m)
		}
	}
	if got := packageMatcher("libssl3", false); got("libssl3t64-dev") || got("libssl3-dev") || !got("libssl3t64") {
		t.Error("packageMatcher libssl3: t64 only as the whole suffix")
	}
}
