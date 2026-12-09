package match

import (
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// securitySupport imports rows as the debian-security-support list.
func (e *env) securitySupport(rows ...store.SecuritySupport) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, feeds.SecuritySupportFeed)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.InsertSecuritySupport(ctx, gen, rows); err != nil {
		e.t.Fatal(err)
	}
	st := store.FeedState{Name: feeds.SecuritySupportFeed, Gen: gen, LastAttempt: e.now, LastSuccess: e.now, LastChange: e.now,
		Records: int64(len(rows))}
	if err := e.st.CommitFeedImport(ctx, st, nil); err != nil {
		e.t.Fatal(err)
	}
}

// supportList is a bookworm list in the shape of security-support.deb12:
// patterns, a supported exception, ended with and without a date, ending,
// limited, and a line for another release.
var supportList = []store.SecuritySupport{
	{Release: "12", Seq: 1, Pattern: "golang-golang-x-net", Status: "supported"},
	{Release: "12", Seq: 2, Pattern: "golang.*", Status: "limited", Details: "See README.Debian.security"},
	{Release: "12", Seq: 3, Pattern: "mupdf", Status: "non-supported", LastVersion: "1.21.1+ds2-1", Ends: "2026-03-01", Details: "Too many issues"},
	{Release: "12", Seq: 4, Pattern: "wolfssl", Status: "non-supported", Details: "Unsuitable"},
	{Release: "12", Seq: 5, Pattern: "nodejs", Status: "non-supported", LastVersion: "18.20.4+dfsg-1~deb12u1", Ends: "2027-01-31", Details: "EOL upstream"},
	{Release: "12", Seq: 6, Pattern: "mupdf", Status: "limited", Details: "never reached: the first line decides"},
	{Release: "13", Seq: 1, Pattern: "openssl", Status: "non-supported", Details: "other release"},
}

func TestSupportLimits(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm)
	pkgs := []model.Package{
		pkg("libmupdf-dev", "mupdf", "1.21.1+ds2-1"), pkg("libwolfssl35", "wolfssl", "5.5.4-2+deb12u1"),
		pkg("nodejs", "nodejs", "18.20.4+dfsg-1~deb12u1"), pkg("golang-1.19-go", "golang-1.19", "1.19.8-2"),
		pkg("golang-golang-x-net-dev", "golang-golang-x-net", "1:0.7.0+dfsg-1"), pkg("libssl3", "openssl", "3.0.22-1~deb12u2"),
	}
	e.scan(pkgs)
	e.match()
	if got := e.state().Pending.SecuritySupport; got != nil {
		t.Errorf("feed not imported: %+v", got)
	}

	e.securitySupport(supportList...)
	e.scan(pkgs)
	e.match()
	want := []store.SupportLimit{
		{Source: "golang-1.19", Status: store.SupportLimitLimited, Details: "See README.Debian.security"},
		{Source: "mupdf", Status: store.SupportLimitEnded, Ends: "2026-03-01", LastVersion: "1.21.1+ds2-1", Details: "Too many issues"},
		{Source: "nodejs", Status: store.SupportLimitEnding, Ends: "2027-01-31", LastVersion: "18.20.4+dfsg-1~deb12u1", Details: "EOL upstream"},
		{Source: "wolfssl", Status: store.SupportLimitEnded, Details: "Unsuitable"},
	}
	if got := e.state().Pending.SecuritySupport; !slices.Equal(got, want) {
		t.Errorf("limits:\n got %+v\nwant %+v", got, want)
	}

	// The date passes: ending becomes ended on that day (UTC).
	e.now = time.Date(2027, 1, 31, 0, 30, 0, 0, time.UTC)
	e.scan(pkgs)
	e.match()
	got := e.state().Pending.SecuritySupport
	if i := slices.IndexFunc(got, func(l store.SupportLimit) bool { return l.Source == "nodejs" }); i < 0 || got[i].Status != store.SupportLimitEnded {
		t.Errorf("nodejs after its date: %+v", got)
	}
}

// A new list is applied without a new scan.
func TestSupportFeedChanged(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm)
	e.scan([]model.Package{pkg("libwolfssl35", "wolfssl", "5.5.4-2+deb12u1")})
	e.match()
	e.securitySupport(supportList...)
	e.match()
	if got := e.state().Pending.SecuritySupport; len(got) != 1 || got[0].Source != "wolfssl" {
		t.Errorf("after import: %+v", got)
	}
	e.securitySupport(supportList[0])
	e.match()
	if got := e.state().Pending.SecuritySupport; got != nil {
		t.Errorf("after removal from the list: %+v", got)
	}
}

func TestDebianMajor(t *testing.T) {
	for in, want := range map[string]string{"12": "12", "13": "13", "": "", "12.5": "", "trixie/sid": ""} {
		if got := debianMajor(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
