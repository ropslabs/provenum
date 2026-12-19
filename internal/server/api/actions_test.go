package api

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/store"
)

func (f *fixture) seed(t *testing.T) actiontest.Fleet {
	t.Helper()
	fl, err := actiontest.Seed(t.Context(), f.st, time.Unix(f.now.Load(), 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return fl
}

// get decodes a JSON response into v.
func (f *fixture) get(t *testing.T, path string, v any) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.admin)
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
	}
	return resp.StatusCode
}

func TestListActions(t *testing.T) {
	f := setup(t)
	var empty ActionsResponse
	if code := f.get(t, "/api/v1/actions", &empty); code != http.StatusOK || empty.Actions == nil || len(empty.Actions) != 0 {
		t.Fatalf("empty: %d %+v", code, empty)
	}
	f.seed(t)

	titles := func(q string) []string {
		t.Helper()
		var r ActionsResponse
		if code := f.get(t, "/api/v1/actions"+q, &r); code != http.StatusOK {
			t.Fatalf("%s: %d", q, code)
		}
		var out []string
		for _, a := range r.Actions {
			out = append(out, a.Kind+" "+strings.Join(a.Hosts, ","))
		}
		return out
	}
	all := []string{"package-upgrade web-01,web-02", "apt-sources db-01", "package-upgrade web-01,web-02"}
	if got := titles(""); !slices.Equal(got, all) {
		t.Errorf("all: %q", got)
	}
	for q, want := range map[string][]string{
		"?priority=P1":                  {"package-upgrade web-01,web-02"},
		"?priority=p0&kind=apt-sources": {"apt-sources db-01"},
		"?host=db-01":                   {"apt-sources db-01"},
		"?kind=host-reboot":             nil,
		"?status=closed":                nil,
		"?status=all&priority=0,1":      all,
	} {
		if got := titles(q); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}

	var r ActionsResponse
	f.get(t, "/api/v1/actions", &r)
	a := r.Actions[1]
	if a.Variant != store.AptAddSecurity || a.Priority != 0 || a.Reasons[0] != "security repository not configured (no source for bookworm-security)" ||
		a.Status != store.ActionOpen || a.ClosedAt != nil {
		t.Errorf("apt-sources %+v", a)
	}

	for q, code := range map[string]int{
		"?priority=P4": http.StatusBadRequest, "?kind=reboot": http.StatusBadRequest, "?status=done": http.StatusBadRequest,
		"?host=nope": http.StatusNotFound,
	} {
		if got := f.get(t, "/api/v1/actions"+q, &r); got != code {
			t.Errorf("%s: %d, want %d", q, got, code)
		}
	}
}

func TestGetAction(t *testing.T) {
	f := setup(t)
	f.seed(t)
	var r ActionsResponse
	f.get(t, "/api/v1/actions?kind=package-upgrade&priority=P1", &r)
	id := r.Actions[0].ID

	var d ActionDetail
	if code := f.get(t, "/api/v1/actions/"+id, &d); code != http.StatusOK {
		t.Fatalf("get: %d", code)
	}
	if d.Title != "Upgrade openssl · 2 Debian bookworm hosts" || d.Effect != "closes 1 CVE" || len(d.Targets) != 2 || d.Evidence != nil {
		t.Fatalf("detail %+v", d)
	}
	web := d.Targets[0]
	if web.Host != "web-01" || web.Priority != 1 || web.Use != store.UsageYes || !slices.Equal(web.UsedBy, []string{"nginx.service"}) ||
		!slices.Equal(web.Detail, []string{"libssl3 " + actiontest.OpenSSLOld + " → " + actiontest.OpenSSLFix}) ||
		!slices.Equal(web.Packages, []store.PackageUpgrade{{Name: "libssl3", Arch: "amd64", From: actiontest.OpenSSLOld, To: actiontest.OpenSSLFix}}) {
		t.Errorf("web-01 %+v", web)
	}
	if t2 := d.Targets[1]; t2.Host != "web-02" || t2.Priority != 3 || t2.Use != store.UsageNo || t2.UsedBy != nil {
		t.Errorf("web-02 %+v", t2)
	}

	if code := f.get(t, "/api/v1/actions/"+id+"?evidence=true", &d); code != http.StatusOK || len(d.Evidence) != 2 {
		t.Fatalf("evidence: %d %+v", code, d.Evidence)
	}
	ev := d.Evidence[0]
	if ev.Host != "web-01" || ev.Advisory != actiontest.OpenSSLCVE || ev.Priority != 1 || ev.Installed != actiontest.OpenSSLOld ||
		ev.Fixed != actiontest.OpenSSLFix || ev.EPSS == nil || ev.EPSS.Score != 0.62 || ev.EPSS.Date != actiontest.EPSSDate || ev.KEV != nil ||
		!slices.Equal(ev.Basis, []string{"EPSS 0.62 (2026-12-07), alert threshold 0.50", "Debian urgency: medium", "used by nginx.service"}) ||
		!slices.Contains(ev.Links, "https://security-tracker.debian.org/tracker/CVE-2099-0042") ||
		len(ev.Events) != 1 || ev.Events[0].To != store.FindingFixAvailable {
		t.Errorf("evidence %+v", ev)
	}
	if len(d.Sources) != 2 || !strings.HasPrefix(d.Sources[0], "Debian Security Tracker") || !strings.Contains(d.Sources[1], "FIRST") {
		t.Errorf("sources %q", d.Sources)
	}
	if ev := d.Evidence[1]; ev.Host != "web-02" || ev.Priority != 3 ||
		!slices.Contains(ev.Basis, "not in use by a running process (P2 → P3)") {
		t.Errorf("evidence web-02 %+v", ev)
	}

	var kev ActionDetail
	f.get(t, "/api/v1/actions?kind=apt-sources", &r)
	f.get(t, "/api/v1/actions/"+r.Actions[0].ID+"?evidence=1", &kev)
	if len(kev.Evidence) != 2 || kev.Evidence[0].KEV == nil || kev.Evidence[0].KEV.DateAdded != "2022-06-27" ||
		kev.Evidence[0].State != store.FindingFixPublished || kev.Evidence[0].Reasons[0] != "security repository not configured (no source for bookworm-security)" {
		t.Errorf("KEV evidence %+v", kev.Evidence)
	}

	if code := f.get(t, "/api/v1/actions/a000000000", &d); code != http.StatusNotFound {
		t.Errorf("unknown: %d", code)
	}
	if code := f.get(t, "/api/v1/actions/"+id+"?evidence=maybe", &d); code != http.StatusBadRequest {
		t.Errorf("bad evidence: %d", code)
	}
}

func TestUseOf(t *testing.T) {
	yes := store.Usage{InUse: store.UsageYes, Privileged: store.UsageNo}
	no := store.Usage{InUse: store.UsageNo, Privileged: store.UsageNo}
	priv := store.Usage{InUse: store.UsageNo, Privileged: store.UsageYes}
	unknown := store.Usage{InUse: store.UsageUnknown, Privileged: store.UsageNo}
	for _, c := range []struct {
		us   []store.Usage
		want string
	}{
		{nil, ""},
		{[]store.Usage{no}, store.UsageNo},
		{[]store.Usage{no, unknown}, store.UsageUnknown},
		{[]store.Usage{unknown, priv}, "privileged"},
		{[]store.Usage{priv, unknown}, "privileged"},
		{[]store.Usage{priv, yes}, store.UsageYes},
		{[]store.Usage{{}}, store.UsageUnknown},
	} {
		if got := useOf(c.us); got != c.want {
			t.Errorf("%+v: %q, want %q", c.us, got, c.want)
		}
	}
}

// Evidence credits the feeds it rests on: Canonical's data for Ubuntu
// findings (CC BY-SA 4.0 needs the attribution where it is shown).
func TestEvidenceSourcesUbuntu(t *testing.T) {
	got := evidenceSources([]FindingEvidence{{Ecosystem: "Ubuntu:24.04"}, {Ecosystem: "Debian:bookworm"}})
	if len(got) != 2 || !strings.Contains(got[0], "Debian") || !strings.Contains(got[1], "Canonical Ltd.") {
		t.Errorf("sources: %q", got)
	}
}
