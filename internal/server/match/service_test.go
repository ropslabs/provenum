package match

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// env is a server store with one Debian 12 host, its scans going through
// ingest like real ones, and a matcher.
type env struct {
	t   *testing.T
	st  *store.SQLite
	in  *ingest.Ingester
	m   *Service
	now time.Time
	// release is the host's Debian codename in the next scan (bookworm).
	release string
	// os replaces the Debian os-release of the next scan (Ubuntu); its
	// codename should be release, which names the apt lists.
	os *model.OSRelease
	// kernel is the next scan's kernel; nil: the kernel collector did not run.
	kernel *model.Kernel
	// lists are added to the next scan's apt lists; listAge is how old its
	// Debian lists are (0: an hour).
	lists   []model.AptList
	listAge time.Duration
	// processes are the next scan's procmaps data; procmaps is its status
	// ("": ok, "-": not collected).
	processes []model.ProcessGroup
	procmaps  model.CollectorStatus
	// packageLog is the next scan's dpkglog data; nil: not collected.
	packageLog *model.PackageLog
	// privileged are the next scan's privileged files; privStatus is the
	// collector's status ("": ok, "-": not collected).
	privileged []model.PrivilegedFile
	privStatus model.CollectorStatus
	// containers are the next scan's containers; nil: not collected.
	containers []model.Container
}

const hostID = "id-web-01"

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{t: t, st: st, now: t0, release: "bookworm"}
	h := store.Host{ID: hostID, Name: "web-01", Address: "web-01", Port: 22, User: "provenum", Mode: store.ModeSSHInstalled,
		KeyStatus: store.KeyPending, CreatedAt: t0, UpdatedAt: t0}
	if err := st.CreateHost(t.Context(), h, store.AuditEntry{Actor: "t", Action: "host.create"}); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return e.now }
	e.in = ingest.New(st, quiet, ingest.Options{Now: now})
	if e.m, err = New(st, quiet, Options{Now: now}); err != nil {
		t.Fatal(err)
	}
	e.eol(t0, debianEOL...)
	return e
}

// debianEOL are Debian's cycles on endoflife.date on 2026-12-07.
var debianEOL = []store.EOLRelease{
	{Product: "debian", Release: "13", Codename: "Trixie", EOASFrom: "2028-08-09", EOLFrom: "2030-06-30", EOESFrom: "2035-06-30", Maintained: true},
	{Product: "debian", Release: "12", Codename: "Bookworm", EOASFrom: "2026-07-11", EOLFrom: "2028-06-30", EOESFrom: "2033-06-30", Maintained: true},
	{Product: "debian", Release: "11", Codename: "Bullseye", EOASFrom: "2024-08-14", EOLFrom: "2026-08-31", EOL: true, EOESFrom: "2031-06-30"},
}

// eol imports rows as the endoflife.date data, last checked at checked.
func (e *env) eol(checked time.Time, rows ...store.EOLRelease) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, "endoflife")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.InsertEOLReleases(ctx, gen, rows); err != nil {
		e.t.Fatal(err)
	}
	st := store.FeedState{Name: "endoflife", Gen: gen, LastAttempt: checked, LastSuccess: checked, LastChange: checked, Records: int64(len(rows))}
	if err := e.st.CommitFeedImport(ctx, st, nil); err != nil {
		e.t.Fatal(err)
	}
}

// pkg is an installed package whose binary and source versions are equal.
func pkg(name, src, version string) model.Package {
	return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: src, SourceVersion: version, Status: "installed", Want: "install"}
}

// scan ingests and records a snapshot taken now, like a scan. With
// pkgs == nil the dpkg collector failed.
func (e *env) scan(pkgs []model.Package, offered ...model.AvailablePackage) {
	e.t.Helper()
	e.now = e.now.Add(time.Hour)
	ok := func(name string) model.CollectorRun { return model.CollectorRun{Name: name, Status: model.StatusOK} }
	listAge := cmp.Or(e.listAge, time.Hour)
	snap := model.Snapshot{Schema: model.SnapshotSchemaVersion, CollectedAt: e.now,
		Agent:      model.Agent{Name: "provenum-collect", Version: "test", Root: true},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), ok("aptsources")},
		Host: &model.Host{Hostname: "web-01", OS: &model.OSRelease{ID: "debian", VersionID: debianVersion[e.release],
			VersionCodename: e.release, PrettyName: "Debian GNU/Linux " + debianVersion[e.release] + " (" + e.release + ")"}},
		Packages: pkgs,
		AptLists: []model.AptList{
			{ID: "main", Codename: e.release, ModifiedAt: e.now.Add(-listAge)},
			{ID: "security", Codename: e.release + "-security", ModifiedAt: e.now.Add(-listAge)},
		},
		Available: offered,
	}
	snap.AptLists = append(snap.AptLists, e.lists...)
	if e.os != nil {
		snap.Host.OS = e.os
	}
	if e.containers != nil {
		snap.Collectors = append(snap.Collectors, ok("containers.docker"), ok("containerpkgs"))
		snap.Containers = e.containers
	}
	if e.kernel != nil {
		snap.Collectors = append(snap.Collectors, ok("kernel"))
		snap.Host.Kernel = e.kernel
	}
	switch e.procmaps {
	case "":
		snap.Collectors = append(snap.Collectors, ok("procmaps"))
		snap.Processes = append([]model.ProcessGroup{}, e.processes...)
	case "-":
	default:
		snap.Collectors = append(snap.Collectors, model.CollectorRun{Name: "procmaps", Status: e.procmaps, Error: "permission denied"})
	}
	switch e.privStatus {
	case "":
		snap.Collectors = append(snap.Collectors, ok("privileged"))
		snap.PrivilegedFiles = append([]model.PrivilegedFile{}, e.privileged...)
	case "-":
	default:
		snap.Collectors = append(snap.Collectors, model.CollectorRun{Name: "privileged", Status: e.privStatus, Error: "could not check"})
	}
	if e.packageLog != nil {
		snap.Collectors = append(snap.Collectors, ok("dpkglog"))
		snap.PackageLog = e.packageLog
	}
	if pkgs == nil {
		snap.Collectors[1] = model.CollectorRun{Name: "dpkg", Status: model.StatusFailed, Error: "dpkg database locked"}
		snap.Collectors[2] = model.CollectorRun{Name: "aptsources", Status: model.StatusSkipped, Error: "needs dpkg"}
		snap.AptLists, snap.Available = nil, nil
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.in.Ingest(e.t.Context(), hostID, raw, e.now); err != nil {
		e.t.Fatal(err)
	}
	run := store.ScanRun{HostID: hostID, Trigger: "manual", StartedAt: e.now, FinishedAt: e.now, Status: "ok"}
	if err := e.st.RecordScan(e.t.Context(), run, &store.Snapshot{HostID: hostID, CollectedAt: e.now, ReceivedAt: e.now, JSON: raw}); err != nil {
		e.t.Fatal(err)
	}
}

// tracker imports a generation of the Debian tracker feed with the given
// releases. reject refuses it at commit, like a failed plausibility check.
func (e *env) tracker(releases []string, reject bool, rows ...store.DebianAdvisory) error {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, TrackerFeed)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.InsertDebianAdvisories(ctx, gen, rows); err != nil {
		e.t.Fatal(err)
	}
	st := store.FeedState{Name: TrackerFeed, Gen: gen, LastAttempt: e.now, LastSuccess: e.now, LastChange: e.now,
		Records: int64(len(rows)), Releases: releases}
	return e.st.CommitFeedImport(ctx, st, func(store.FeedState) (*store.AuditEntry, error) {
		if reject {
			return nil, errors.New("would drop 90% of the records")
		}
		return nil, nil //nolint:nilnil // accepted, nothing to audit
	})
}

// frozenTracker imports a generation in which release is kept frozen since
// since, as the feeds service does for a release the tracker lacks.
func (e *env) frozenTracker(releases []string, release string, since time.Time, rows ...store.DebianAdvisory) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, TrackerFeed)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.InsertDebianAdvisories(ctx, gen, rows); err != nil {
		e.t.Fatal(err)
	}
	rs := map[string]store.ReleaseState{}
	for _, r := range releases {
		rs[r] = store.ReleaseState{Records: 1}
	}
	rs[release] = store.ReleaseState{Records: 1, MissingSince: since}
	st := store.FeedState{Name: TrackerFeed, Gen: gen, LastAttempt: e.now, LastSuccess: e.now, LastChange: e.now,
		Records: int64(len(rows)), Releases: releases, ReleaseState: rs}
	if err := e.st.CommitFeedImport(ctx, st, nil); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) mustTracker(releases []string, rows ...store.DebianAdvisory) {
	e.t.Helper()
	if err := e.tracker(releases, false, rows...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) match() Result {
	e.t.Helper()
	e.now = e.now.Add(time.Minute)
	r, err := e.m.Host(e.t.Context(), hostID)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// findings returns the host's findings by advisory.
func (e *env) findings() map[string]store.Finding {
	e.t.Helper()
	list, err := e.st.FindingsByHost(e.t.Context(), hostID)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]store.Finding{}
	for _, f := range list {
		out[f.Advisory] = f
	}
	return out
}

func (e *env) events(f store.Finding) []string {
	e.t.Helper()
	list, err := e.st.FindingEvents(e.t.Context(), f.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, ev := range list {
		out = append(out, ev.From+">"+ev.To)
	}
	return out
}

func (e *env) state() store.MatchState {
	e.t.Helper()
	s, err := e.st.MatchStateByHost(e.t.Context(), hostID)
	if err != nil {
		e.t.Fatal(err)
	}
	checkShortForms(e.t, s.Gaps)
	return s
}

// checkShortForms: every gap of a match state has a short form in plain
// words for the summary (level 0), without the technical terms of its
// detail.
func checkShortForms(t *testing.T, gaps []store.Gap) {
	t.Helper()
	for _, g := range gaps {
		if g.Short == "" || g.Detail == "" || g.Short == g.Detail {
			t.Errorf("gap without a short form: %+v", g)
		}
		for _, term := range []string{"advisor", "dpkg", "collector", "fix_published", "uname", "UTC", "Tracker"} {
			if strings.Contains(g.Short, term) {
				t.Errorf("short form %q has the technical term %q", g.Short, term)
			}
		}
	}
}

var bookworm = []string{"bookworm", "trixie"}

var debianVersion = map[string]string{"bullseye": "11", "bookworm": "12", "trixie": "13"}

func (e *env) wantState(adv, state string) store.Finding {
	e.t.Helper()
	f, ok := e.findings()[adv]
	if !ok {
		e.t.Fatalf("%s: no finding", adv)
	}
	if f.State != state {
		e.t.Fatalf("%s: state %s %q, want %s", adv, f.State, f.Reasons, state)
	}
	if store.FindingOpen(state) != f.ClosedAt.IsZero() {
		e.t.Fatalf("%s: state %s, closed at %v", adv, f.State, f.ClosedAt)
	}
	return f
}

// ADR 0010: an advisory that leaves the feed (TEMP → CVE) closes its
// finding as advisory_removed, never remediated; a fixed version installed
// later still gives remediated.
func TestAdvisoryRemovedIsNotRemediated(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.mustTracker(bookworm,
		adv("openssl", "TEMP-0000000-1A2B3C", "open", ""),
		adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	if r := e.match(); r.Opened != 2 || r.Status != store.MatchMatched {
		t.Fatalf("first match: %+v", r)
	}
	e.wantState("TEMP-0000000-1A2B3C", store.FindingAffected)
	e.wantState("CVE-2099-0001", store.FindingFixPublished)

	// Debian assigns a CVE: the TEMP ID is gone, the CVE is new.
	e.mustTracker(bookworm,
		adv("openssl", "CVE-2099-0002", "open", ""),
		adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"))
	if r := e.match(); r.Opened != 1 || r.Closed != 1 || r.Changed != 0 {
		t.Fatalf("after TEMP → CVE: %+v", r)
	}
	temp := e.wantState("TEMP-0000000-1A2B3C", store.FindingAdvisoryRemoved)
	if want := []string{"advisory TEMP-0000000-1A2B3C no longer listed for openssl in bookworm by the Debian Security Tracker"}; !slices.Equal(temp.Reasons, want) {
		t.Errorf("reasons %q", temp.Reasons)
	}
	e.wantState("CVE-2099-0002", store.FindingAffected)

	// The fix is installed: remediated, and only now.
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.23-1~deb12u1")})
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after the upgrade: %+v", r)
	}
	fixed := e.wantState("CVE-2099-0001", store.FindingRemediated)
	if want := []string{"fixed version 3.0.23-1~deb12u1 or newer installed"}; !slices.Equal(fixed.Reasons, want) {
		t.Errorf("reasons %q", fixed.Reasons)
	}
	if got := e.events(fixed); !slices.Equal(got, []string{">fix_published", "fix_published>remediated"}) {
		t.Errorf("CVE events %q", got)
	}
	// The TEMP finding stays closed as removed: it never becomes fixed.
	temp = e.wantState("TEMP-0000000-1A2B3C", store.FindingAdvisoryRemoved)
	if got := e.events(temp); !slices.Equal(got, []string{">affected", "affected>advisory_removed"}) {
		t.Errorf("TEMP events %q", got)
	}
	e.wantState("CVE-2099-0002", store.FindingAffected) // no fix: still open
}

// ADR 0010: only a successful dpkg scan can close a finding because of the
// host. While dpkg fails, a feed that now names the installed version as
// fixed changes nothing; the next good scan remediates.
func TestRemediatedNeedsASuccessfulScan(t *testing.T) {
	e := newEnv(t)
	installed := []model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")}
	e.scan(installed)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)

	e.scan(nil) // dpkg failed
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.22-1~deb12u2"))
	if r := e.match(); r.Closed != 0 {
		t.Fatalf("closed on a failed scan: %+v", r)
	}
	e.wantState("CVE-2099-0001", store.FindingAffected)
	if gaps := details(e.state().Gaps); len(gaps) == 0 || !strings.Contains(gaps[0], "dpkg failed since") {
		t.Errorf("gaps %q", gaps)
	}

	e.scan(installed)
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after a good scan: %+v", r)
	}
	e.wantState("CVE-2099-0001", store.FindingRemediated)
}

// ADR 0010: a rejected import closes nothing.
func TestRejectedImportClosesNothing(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""), adv("openssl", "CVE-2099-0002", "open", ""))
	e.match()
	before := e.findings()

	if err := e.tracker(bookworm, true, adv("openssl", "CVE-2099-0001", "open", "")); err == nil {
		t.Fatal("import not rejected")
	}
	if r := e.match(); r != (Result{Status: store.MatchMatched}) {
		t.Fatalf("after a rejected import: %+v", r)
	}
	after := e.findings()
	for adv, f := range before {
		if a := after[adv]; a.State != f.State || !a.UpdatedAt.Equal(f.UpdatedAt) {
			t.Errorf("%s changed: %s -> %s", adv, f.State, a.State)
		}
	}
}

// ADR 0010: a release that leaves the feed, also by a forced import,
// closes nothing; its hosts get the gap "no advisory data".
func TestReleaseLeavingTheFeedClosesNothing(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)

	// Accepted (forced): only trixie is left.
	trixieRow := adv("openssl", "CVE-2099-0001", "open", "")
	trixieRow.Release = "trixie"
	e.mustTracker([]string{"trixie"}, trixieRow)
	if r := e.match(); r != (Result{Status: store.MatchNoAdvisoryData}) {
		t.Fatalf("after the release left: %+v", r)
	}
	e.wantState("CVE-2099-0001", store.FindingAffected)
	st := e.state()
	if st.Status != store.MatchNoAdvisoryData || !slices.Equal(details(st.Gaps), []string{"no advisory data for Debian GNU/Linux 12 (bookworm) (release not imported from the Debian Security Tracker)"}) {
		t.Errorf("match state %+v", st)
	}
	// The host's packages change meanwhile: still nothing closes.
	e.scan([]model.Package{})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)
}

// ADR 0011: a release missing from the tracker keeps its last good data,
// frozen. Its hosts are still matched against it and new findings open. An
// advisory missing from the frozen data closes nothing; what the host
// shows still closes: the known fix installed (remediated), the package
// removed.
func TestFrozenRelease(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2"), pkg("zlib1g", "zlib", "1:1.2.13.dfsg-1"),
		pkg("libxml2", "libxml2", "2.9.14+dfsg-1.3~deb12u1")})
	rows := []store.DebianAdvisory{
		adv("openssl", "CVE-2099-0001", "resolved", "3.0.22-1~deb12u3"),
		adv("zlib", "CVE-2099-0002", "open", ""),
		adv("curl", "CVE-2099-0003", "open", ""),
		adv("libxml2", "CVE-2099-0004", "open", ""),
	}
	e.mustTracker(bookworm, rows...)
	e.match()
	e.wantState("CVE-2099-0001", store.FindingFixPublished)
	e.wantState("CVE-2099-0004", store.FindingAffected)

	// Frozen data without the libxml2 advisory (the last good import
	// before the release left the tracker no longer had it).
	since := e.now
	e.frozenTracker(bookworm, "bookworm", since, rows[:3]...)
	if r := e.match(); r.Closed != 0 {
		t.Fatalf("an advisory missing from frozen data closed a finding: %+v", r)
	}
	e.wantState("CVE-2099-0004", store.FindingAffected)
	want := "advisory data for bookworm is out of date: release missing from the Debian Security Tracker since " +
		since.UTC().Format(time.DateTime) + " UTC; its last good data is used, and an advisory missing from it closes nothing"
	if st := e.state(); !slices.Contains(details(st.Gaps), want) {
		t.Errorf("gaps %+v", st.Gaps)
	}

	// The known fix installed, zlib removed, curl installed.
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u3"), pkg("curl", "curl", "7.88.1-10"),
		pkg("libxml2", "libxml2", "2.9.14+dfsg-1.3~deb12u1")})
	if r := e.match(); r.Status != store.MatchMatched || r.Opened != 1 || r.Closed != 2 {
		t.Fatalf("frozen: %+v", r)
	}
	if f := e.wantState("CVE-2099-0001", store.FindingRemediated); !strings.Contains(strings.Join(f.Reasons, " "), "3.0.22-1~deb12u3") {
		t.Errorf("remediated reasons %q", f.Reasons)
	}
	e.wantState("CVE-2099-0002", store.FindingPackageRemoved)
	e.wantState("CVE-2099-0003", store.FindingAffected)
	e.wantState("CVE-2099-0004", store.FindingAffected)
}

// ADR 0010: a closed advisory_removed finding reopens when the advisory
// returns for the same package and release.
func TestAdvisoryBackReopens(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	row := adv("openssl", "CVE-2099-0001", "open", "")
	e.mustTracker(bookworm, row)
	e.match()
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0009", "open", ""))
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAdvisoryRemoved)
	e.mustTracker(bookworm, row, adv("openssl", "CVE-2099-0009", "open", ""))
	if r := e.match(); r.Opened != 1 {
		t.Fatalf("advisory back: %+v", r)
	}
	f := e.wantState("CVE-2099-0001", store.FindingAffected)
	if !f.OpenedAt.Equal(e.now) || len(f.Reasons) != 0 {
		t.Errorf("reopened finding %+v", f)
	}
	if got := e.events(f); !slices.Equal(got, []string{">affected", "affected>advisory_removed", "advisory_removed>affected"}) {
		t.Errorf("events %q", got)
	}
}

// A tracker that now lists the release as not affected closes the finding
// as advisory_removed, not remediated: the host did not change.
func TestNotAffectedIsNotRemediated(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
	e.match()
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "0"))
	e.match()
	f := e.wantState("CVE-2099-0001", store.FindingAdvisoryRemoved)
	if !slices.Equal(f.Reasons, []string{ReasonNotAffected}) {
		t.Errorf("reasons %q", f.Reasons)
	}
	if ReasonNotAffected != "tracker: release not affected" {
		t.Errorf("the reason is part of the documented interface: %q", ReasonNotAffected)
	}
}

// After an in-place upgrade (bookworm → trixie) the open findings of the old
// release close as package_removed with a reason that names the upgrade;
// the new release's findings open on their own. Only a successful scan
// closes them.
func TestReleaseUpgradeClosesOldFindings(t *testing.T) {
	e := newEnv(t)
	trixieRow := func(src, id, status, fixed string) store.DebianAdvisory {
		r := adv(src, id, status, fixed)
		r.Release = "trixie"
		return r
	}
	e.mustTracker(bookworm,
		adv("openssl", "CVE-2099-0001", "open", ""),
		trixieRow("openssl", "CVE-2099-0002", "open", ""))
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)

	e.release = "trixie"
	e.scan(nil) // upgraded, but dpkg failed: the old findings stay open
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)
	if _, ok := e.findings()["CVE-2099-0002"]; ok {
		t.Error("the bookworm inventory was matched against trixie")
	}

	e.scan([]model.Package{pkg("libssl3t64", "openssl", "3.5.4-1~deb13u1")})
	if r := e.match(); r.Opened != 1 || r.Closed != 1 {
		t.Fatalf("after the upgrade: %+v", r)
	}
	old := e.wantState("CVE-2099-0001", store.FindingPackageRemoved)
	if !slices.Equal(old.Reasons, []string{"host upgraded bookworm → trixie"}) || old.Ecosystem != "Debian:bookworm" {
		t.Errorf("old release: %+v", old)
	}
	if f := e.wantState("CVE-2099-0002", store.FindingAffected); f.Ecosystem != "Debian:trixie" {
		t.Errorf("new release: %+v", f)
	}
}

// A package removed by a successful scan closes its findings as
// package_removed, not remediated; reinstalled, they reopen.
func TestPackageRemoved(t *testing.T) {
	e := newEnv(t)
	installed := []model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2"), pkg("curl", "curl", "7.88.1-10")}
	e.scan(installed)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
	e.match()
	e.scan(nil) // dpkg failed: nothing is known to be removed
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)
	e.scan(installed[1:])
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after removal: %+v", r)
	}
	e.wantState("CVE-2099-0001", store.FindingPackageRemoved)
	e.scan(installed)
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)
}

// What a host without advisory data shows, and that its findings are not
// touched.
func TestMatchStates(t *testing.T) {
	e := newEnv(t)
	if r, err := e.m.Host(t.Context(), hostID); err != nil || r != (Result{}) {
		t.Fatalf("never ingested: %+v %v", r, err)
	}
	e.scan(nil)
	e.match()
	if st := e.state(); st.Status != store.MatchNoInventory {
		t.Errorf("dpkg never succeeded: %+v", st)
	}
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.match()
	if st := e.state(); st.Status != store.MatchNoAdvisoryData || !strings.Contains(st.Gaps[0].Detail, "not been imported yet") {
		t.Errorf("no tracker data: %+v", st)
	}
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "resolved", "3.0.23-1~deb12u1"),
		adv("linux", "CVE-2099-0002", "open", ""))
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2"), pkg("linux-libc-dev", "linux", "6.1.192-3")},
		available("libssl3", "amd64", model.AvailableVersion{Version: "3.0.23-1~deb12u1", Lists: []string{"security"}}))
	e.match()
	st := e.state()
	if st.Status != store.MatchMatched || st.Ecosystem != "Debian:bookworm" || st.FeedGen == 0 ||
		!slices.Equal(details(st.Gaps), []string{"kernel unknown (not collected): kernel advisories are not matched"}) {
		t.Errorf("matched: %+v", st)
	}
	e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	if _, ok := e.findings()["CVE-2099-0002"]; ok {
		t.Error("kernel advisory matched")
	}
}

// Package lists older than apt_lists_max_age offer nothing newer: the
// host's pending updates are then unknown, never "up to date" (drill
// 2026-12-17, principle 8), in the match state and in the level 2 list,
// also before advisory data is loaded.
func TestPendingUpdatesWithOutdatedLists(t *testing.T) {
	e := newEnv(t)
	e.listAge = 199 * 24 * time.Hour
	installed := pkg("libssl3", "openssl", "3.0.22-1~deb12u2")
	asOld := available("libssl3", "amd64", model.AvailableVersion{Version: "3.0.22-1~deb12u2", Lists: []string{"main"}})
	e.scan([]model.Package{installed}, asOld)
	e.match()
	st := e.state()
	if st.Pending.Updates == nil || st.Pending.Updates.Packages != 0 || st.Pending.Updates.ListsOutdated != "apt lists 199 days old" {
		t.Fatalf("outdated lists: %+v", st.Pending.Updates)
	}
	l, err := ListUpdates(t.Context(), e.st, hostID)
	if err != nil || len(l.Updates) != 0 || l.ListsOutdated != "apt lists 199 days old" {
		t.Errorf("list: %+v %v", l, err)
	}

	e.listAge = 0
	e.scan([]model.Package{installed}, asOld)
	e.match()
	if u := e.state().Pending.Updates; u == nil || u.Packages != 0 || u.ListsOutdated != "" {
		t.Errorf("fresh lists, up to date: %+v", u)
	}
	if l, err := ListUpdates(t.Context(), e.st, hostID); err != nil || l.ListsOutdated != "" {
		t.Errorf("fresh list: %+v %v", l, err)
	}
}

// A host that is not Debian has no advisory data, but its pending updates
// are what apt upgrade would install all the same (ROADMAP M4 2.3): counted
// in the match state for the Assets view, unknown with the cause when its
// lists are outdated.
// Pending updates need no advisory data: an Ubuntu host without
// Canonical's data has them too.
func TestPendingUpdatesNotDebian(t *testing.T) {
	e := newEnv(t)
	e.release = "noble"
	e.os = &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble", PrettyName: "Ubuntu 24.04.3 LTS"}
	installed := []model.Package{pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.5"), pkg("curl", "curl", "8.5.0-2ubuntu10.6")}
	newer := available("libssl3t64", "amd64", model.AvailableVersion{Version: "3.0.13-0ubuntu3.6", Lists: []string{"security"}})
	e.scan(installed, newer)
	e.match()
	st := e.state()
	if st.Status != store.MatchNoAdvisoryData || !strings.Contains(st.Gaps[0].Detail, "Canonical's OSV data has not been imported yet") {
		t.Fatalf("state: %+v", st)
	}
	if u := st.Pending.Updates; u == nil || u.Packages != 1 || u.ListsOutdated != "" || u.Unknown != "" {
		t.Fatalf("updates: %+v", u)
	}
	l, err := ListUpdates(t.Context(), e.st, hostID)
	if err != nil || len(l.Updates) != 1 || l.Updates[0].Candidate != "3.0.13-0ubuntu3.6" || l.SecurityUnknown == "" {
		t.Errorf("list: %+v %v", l, err)
	}

	// noble-security is the security suite, as bookworm-security is
	// Debian's: lists 199 days old are the cause, never "up to date".
	e.listAge = 199 * 24 * time.Hour
	e.scan(installed)
	e.match()
	if u := e.state().Pending.Updates; u == nil || u.Packages != 0 || u.ListsOutdated != "apt lists 199 days old" {
		t.Errorf("outdated lists: %+v", u)
	}
}

// A phased candidate (Ubuntu) is a pending update, as apt list
// --upgradable lists it, and marked: apt upgrade may hold it back.
func TestPendingUpdatesPhased(t *testing.T) {
	e := newEnv(t)
	e.release = "noble"
	e.os = &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble", PrettyName: "Ubuntu 24.04.3 LTS"}
	pct := 15
	installed := []model.Package{pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.16"), pkg("curl", "curl", "8.5.0-2ubuntu10.6")}
	e.scan(installed,
		available("libssl3t64", "amd64", model.AvailableVersion{Version: "3.0.13-0ubuntu3.17", Lists: []string{"main"}, Phased: &pct},
			model.AvailableVersion{Version: "3.0.13-0ubuntu3.16", Lists: []string{"security"}}),
		available("curl", "amd64", model.AvailableVersion{Version: "8.5.0-2ubuntu10.7", Lists: []string{"security"}}))
	e.match()
	if u := e.state().Pending.Updates; u == nil || u.Packages != 2 || u.Phased != 1 {
		t.Fatalf("updates: %+v", u)
	}
	l, err := ListUpdates(t.Context(), e.st, hostID)
	if err != nil || len(l.Updates) != 2 {
		t.Fatalf("list: %+v %v", l, err)
	}
	for _, u := range l.Updates {
		if phased := u.Phased != nil && *u.Phased == 15; phased != (u.Name == "libssl3t64") {
			t.Errorf("%s: phased %v", u.Name, u.Phased)
		}
	}
}

// Run recomputes every host at start and after an accepted feed import.
func TestRunFollowsChanges(t *testing.T) {
	e := newEnv(t)
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	later := e.now.Add(24 * time.Hour) // Run reads the clock in its own goroutine
	var err error
	if e.m, err = New(e.st, quiet, Options{Now: func() time.Time { return later }}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool {
		st, err := e.st.MatchStateByHost(t.Context(), hostID)
		return err == nil && st.Status == store.MatchNoAdvisoryData
	})
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
	e.m.FeedChanged(TrackerFeed)
	waitFor(t, func() bool {
		list, err := e.st.FindingsByHost(t.Context(), hostID)
		return err == nil && len(list) == 1
	})
	e.securitySupport(store.SecuritySupport{Release: "12", Seq: 1, Pattern: "openssl", Status: "limited"})
	e.m.FeedChanged(feeds.SecuritySupportFeed)
	waitFor(t, func() bool {
		st, err := e.st.MatchStateByHost(t.Context(), hostID)
		return err == nil && len(st.Pending.SecuritySupport) == 1
	})
	e.scan([]model.Package{})
	e.m.HostChanged(hostID)
	waitFor(t, func() bool {
		list, err := e.st.FindingsByHost(t.Context(), hostID)
		return err == nil && len(list) == 1 && list[0].State == store.FindingPackageRemoved
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The kernel through a reboot (ADR 0010): a fixed image installed but not
// running is fix_available with "reboot needed"; the finding closes as
// remediated only when the fixed build runs, never while the kernel is
// unknown or its build is not known.
func TestKernelReboot(t *testing.T) {
	e := newEnv(t)
	signed := func(name, version string) model.Package {
		return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: "linux-signed-amd64",
			SourceVersion: strings.Replace(version, "-", "+", 1), Status: "installed", Want: "install"}
	}
	pkgs := []model.Package{signed("linux-image-6.1.0-56-amd64", "6.1.192-2"), signed("linux-image-6.1.0-57-amd64", "6.1.192-3")}
	images := []model.KernelImage{
		{Package: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Release: "6.1.0-57-amd64"},
		{Package: "linux-image-6.1.0-56-amd64", Version: "6.1.192-2", Release: "6.1.0-56-amd64"},
	}
	running := func(release, pkg, build string) *model.Kernel {
		return &model.Kernel{Running: release, Build: build, RunningPackage: pkg, Installed: images}
	}
	e.mustTracker(bookworm, adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"))

	e.kernel = running("6.1.0-56-amd64", "linux-image-6.1.0-56-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-2 (2026-11-14)")
	e.scan(pkgs)
	if r := e.match(); r.Opened != 1 {
		t.Fatalf("first match: %+v", r)
	}
	f := e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	if want := []string{"fixed kernel 6.1.0-57-amd64 (6.1.192-3) installed, not running: reboot needed"}; !slices.Equal(f.Reasons, want) || f.Installed != "6.1.192-2" || !f.Reboot {
		t.Errorf("before the reboot: %+v", f)
	}

	// Rebooted, but the kernel collector did not run: nothing closes.
	e.kernel = nil
	e.scan(pkgs)
	e.match()
	e.wantState("CVE-2099-0001", store.FindingFixAvailable)

	// Rebooted, build unknown (an older collector): nothing closes.
	e.kernel = running("6.1.0-57-amd64", "linux-image-6.1.0-57-amd64", "")
	e.scan(pkgs)
	e.match()
	e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	if st := e.state(); len(st.Gaps) != 1 || !strings.Contains(st.Gaps[0].Detail, "build of the running kernel unknown") {
		t.Errorf("gaps %+v", st.Gaps)
	}

	e.kernel = running("6.1.0-57-amd64", "linux-image-6.1.0-57-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-20)")
	e.scan(pkgs)
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after the reboot: %+v", r)
	}
	f = e.wantState("CVE-2099-0001", store.FindingRemediated)
	if want := []string{"fixed version 6.1.192-3 or newer running"}; !slices.Equal(f.Reasons, want) {
		t.Errorf("reasons %q", f.Reasons)
	}
	if st := e.state(); len(st.Gaps) != 0 {
		t.Errorf("gaps %+v", st.Gaps)
	}
}

// A live patch on a Debian host (kpatch) is the same as on Ubuntu (decided
// 2026-12-19): the finding stays as it is, reboot needed, with the note;
// the host has the gap.
func TestKernelLivepatchDebian(t *testing.T) {
	e := newEnv(t)
	signed := model.Package{Name: "linux-image-6.1.0-56-amd64", Arch: "amd64", Version: "6.1.192-2", SourceName: "linux-signed-amd64",
		SourceVersion: "6.1.192+2", Status: "installed", Want: "install"}
	newer := signed
	newer.Name, newer.Version, newer.SourceVersion = "linux-image-6.1.0-57-amd64", "6.1.192-3", "6.1.192+3"
	e.mustTracker(bookworm, adv("linux", "CVE-2099-0001", "resolved", "6.1.192-3"))
	e.kernel = &model.Kernel{Running: "6.1.0-56-amd64", Build: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-2 (2026-11-14)",
		RunningPackage: "linux-image-6.1.0-56-amd64", Installed: []model.KernelImage{
			{Package: "linux-image-6.1.0-57-amd64", Version: "6.1.192-3", Release: "6.1.0-57-amd64"},
			{Package: "linux-image-6.1.0-56-amd64", Version: "6.1.192-2", Release: "6.1.0-56-amd64"}},
		Livepatches: []model.Livepatch{{Name: "kpatch_cve_2099_0001", Enabled: true}}}
	e.scan([]model.Package{signed, newer})
	e.match()
	f := e.wantState("CVE-2099-0001", store.FindingFixAvailable)
	want := []string{"fixed kernel 6.1.0-57-amd64 (6.1.192-3) installed, not running: reboot needed", "Livepatch active, coverage not checked (kpatch_cve_2099_0001)"}
	if !f.Reboot || !slices.Equal(f.Reasons, want) {
		t.Errorf("finding: %+v", f)
	}
	if st := e.state(); !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool { return g.Short == "Livepatch active, coverage not checked" }) {
		t.Errorf("gaps: %+v", st.Gaps)
	}
}

// The matcher uses a package inventory only for the release it was taken
// on: upgraded in place with dpkg failing since, the host has no usable
// inventory, and nothing is matched or closed until dpkg succeeds again.
func TestInventoryMustMatchRelease(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, adv("openssl", "CVE-2099-0001", "open", ""))
	e.scan([]model.Package{pkg("libssl3", "openssl", "3.0.22-1~deb12u2")})
	e.match()
	if st := e.state(); st.Status != store.MatchMatched {
		t.Fatalf("bookworm: %+v", st)
	}

	e.release = "trixie"
	e.scan(nil)
	if r := e.match(); r.Opened+r.Changed+r.Closed != 0 {
		t.Errorf("changed findings without a usable inventory: %+v", r)
	}
	st := e.state()
	if want := []string{"package inventory is from debian 12 bookworm, but the host now runs Debian GNU/Linux 13 (trixie): not matched until dpkg succeeds again"}; st.Status != store.MatchNoInventory || !slices.Equal(details(st.Gaps), want) {
		t.Errorf("after the upgrade: %+v", st)
	}
	e.wantState("CVE-2099-0001", store.FindingAffected)

	e.scan([]model.Package{pkg("libssl3t64", "openssl", "3.5.4-1~deb13u1")})
	e.match()
	if st := e.state(); st.Status != store.MatchMatched || st.Ecosystem != "Debian:trixie" {
		t.Errorf("dpkg back: %+v", st)
	}
}

// When a successful scan proves (by uname -v) that another kernel series
// runs, the old series' findings close as package_removed, not remediated;
// the new series is matched as usual. Without the build nothing closes.
func TestKernelSeriesChange(t *testing.T) {
	e := newEnv(t)
	k61 := model.Package{Name: "linux-image-6.1.0-57-amd64", Arch: "amd64", Version: "6.1.192-3", SourceName: "linux-signed-amd64",
		SourceVersion: "6.1.192+3", Status: "installed", Want: "install"}
	k612 := model.Package{Name: "linux-image-6.12.118+deb12-amd64", Arch: "amd64", Version: "6.12.118-1~deb12u1",
		SourceName: "linux-signed-6.12-amd64", SourceVersion: "6.12.118+1~deb12u1", Status: "installed", Want: "install"}
	images := []model.KernelImage{
		{Package: k612.Name, Version: k612.Version, Release: "6.12.118+deb12-amd64"},
		{Package: k61.Name, Version: k61.Version, Release: "6.1.0-57-amd64"},
	}
	e.mustTracker(bookworm,
		adv("linux", "CVE-2099-0001", "open", ""),
		adv("linux-6.12", "CVE-2099-0002", "open", ""))

	e.kernel = &model.Kernel{Running: "6.1.0-57-amd64", Build: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-20)",
		RunningPackage: k61.Name, Installed: images}
	e.scan([]model.Package{k61, k612})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)
	if _, ok := e.findings()["CVE-2099-0002"]; ok {
		t.Error("linux-6.12 matched while 6.1 runs")
	}

	// 6.12 runs, but its build is unknown: not proven, nothing closes.
	e.kernel = &model.Kernel{Running: "6.12.118+deb12-amd64", RunningPackage: k612.Name, Installed: images}
	e.scan([]model.Package{k61, k612})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingAffected)
	// Below a fix (here: no fix) is certain even by the package version.
	e.wantState("CVE-2099-0002", store.FindingAffected)

	e.kernel.Build = "#1 SMP PREEMPT_DYNAMIC Debian 6.12.118-1~deb12u1 (2026-11-28)"
	e.scan([]model.Package{k61, k612})
	if r := e.match(); r.Closed != 1 {
		t.Fatalf("after moving to 6.12: %+v", r)
	}
	old := e.wantState("CVE-2099-0001", store.FindingPackageRemoved)
	if !slices.Equal(old.Reasons, []string{"running kernel moved to linux-6.12"}) {
		t.Errorf("reasons %q", old.Reasons)
	}
	e.wantState("CVE-2099-0002", store.FindingAffected)
}

// details are the technical details of gaps, the texts the tests check;
// state() checks the short forms (checkShortForms).
func details(gaps []store.Gap) []string {
	out := make([]string, 0, len(gaps))
	for _, g := range gaps {
		out = append(out, g.Detail)
	}
	return out
}
