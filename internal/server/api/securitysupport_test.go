package api

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/store"
)

// debian-security-support on the summary (ended: a section; ending soon: a
// line), on the evidence and on the host (level 3, with limited).
func TestSecuritySupport(t *testing.T) {
	f := setup(t)
	fl := f.seed(t)
	now := time.Unix(f.now.Load(), 0).UTC()
	ends := now.Add(30 * 24 * time.Hour).Format(time.DateOnly)
	if err := actiontest.SeedSecuritySupport(t.Context(), f.st, now, fl,
		store.SecuritySupport{Release: "12", Seq: 1, Pattern: "libxml.*", Status: "non-supported", Details: "Unsuitable"},
		store.SecuritySupport{Release: "12", Seq: 2, Pattern: "openssl", Status: "non-supported", LastVersion: actiontest.OpenSSLFix,
			Ends: ends, Details: "EOL upstream"},
		store.SecuritySupport{Release: "12", Seq: 3, Pattern: "policykit-1", Status: "limited", Details: "trusted callers only"},
	); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"app-01", "db-01", "web-01", "web-02"}

	var s SummaryResponse
	if code := f.get(t, "/api/v1/summary", &s); code != http.StatusOK {
		t.Fatalf("summary: %d", code)
	}
	wantEnded := []PackageSupportInfo{{Ecosystem: "Debian:bookworm", Source: "libxml2", Details: "Unsuitable", Hosts: hosts,
		Advisories: 2, KEV: 1}}
	if !reflect.DeepEqual(s.SecuritySupportEnded, wantEnded) {
		t.Errorf("ended\n got %+v\nwant %+v", s.SecuritySupportEnded, wantEnded)
	}
	wantEnding := []PackageSupportInfo{{Ecosystem: "Debian:bookworm", Source: "openssl", Ends: ends, LastVersion: actiontest.OpenSSLFix,
		Details: "EOL upstream", Hosts: hosts, Advisories: 1}}
	if !reflect.DeepEqual(s.SecuritySupportEnding, wantEnding) {
		t.Errorf("ending\n got %+v\nwant %+v", s.SecuritySupportEnding, wantEnding)
	}
	for _, part := range []string{"; 1 package without Debian security support; ",
		"; Debian security support for openssl ends " + ends + " (4 hosts); "} {
		if !strings.Contains(s.Sentence, part) {
			t.Errorf("sentence %q lacks %q", s.Sentence, part)
		}
	}
	if s.KEV.Advisories != 2 || s.KEV.Packages[0].Package != "libxml2 (Debian bookworm)" ||
		!slices.Equal(s.KEV.Packages[0].Why, []string{"no fix in Debian: its security support for libxml2 ended"}) {
		t.Errorf("KEV %+v", s.KEV)
	}
	var nf NoFixResponse
	if code := f.get(t, "/api/v1/no-fix", &nf); code != http.StatusOK || len(nf.Items) != 0 {
		t.Errorf("libxml2 still on No fix yet: %d %+v", code, nf)
	}

	var h HostInfo
	if code := f.get(t, "/api/v1/hosts/web-01", &h); code != http.StatusOK {
		t.Fatalf("host: %d", code)
	}
	var got []string
	for _, l := range h.SecuritySupport {
		got = append(got, l.Source+" "+l.Status)
	}
	if want := []string{"libxml2 ended", "openssl ending", "policykit-1 limited"}; !slices.Equal(got, want) {
		t.Errorf("host: %v, want %v", got, want)
	}

	var r ActionsResponse
	f.get(t, "/api/v1/actions?kind=package-upgrade&priority=P0", &r)
	var d ActionDetail
	if code := f.get(t, "/api/v1/actions/"+r.Actions[0].ID+"?evidence=true", &d); code != http.StatusOK || len(d.Evidence) == 0 {
		t.Fatalf("evidence: %d %+v", code, d)
	}
	want := "Debian security support for policykit-1 is limited (debian-security-support: trusted callers only)"
	if ev := d.Evidence[0]; ev.Source != "policykit-1" || ev.SecuritySupport != want {
		t.Errorf("evidence %s: %q", ev.Source, ev.SecuritySupport)
	}
}
