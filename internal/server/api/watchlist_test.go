package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/store"
)

// TestWatchlist: reading needs read, changing plan; a watched package's
// upgrade becomes an alert, and each entry says where its open findings
// stand (ADR 0015).
func TestWatchlist(t *testing.T) {
	f := setup(t)
	f.seed(t)
	code, tok := f.createToken(t, f.admin, CreateTokenRequest{Name: "reader", Scopes: []string{"read"}})
	if code != http.StatusCreated {
		t.Fatalf("token: %d", code)
	}
	reader := field[string](t, tok, "secret")
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/watchlist/entries", reader, WatchRequest{Kind: "cve", Value: "CVE-2024-4577"}); code != http.StatusForbidden {
		t.Errorf("add with read only: %d", code)
	}

	add := func(kind, value string) (int, map[string]any) {
		t.Helper()
		code, body, _ := f.do(t, http.MethodPost, "/api/v1/watchlist/entries", f.admin, WatchRequest{Kind: kind, Value: value})
		return code, body
	}
	// A binary package name watches its source (decided 2026-12-14).
	code, body := add("package", "libssl3")
	if code != http.StatusCreated || body["label"] != "package openssl" || body["value"] != "openssl" || body["computed"] != false ||
		body["resolved_from"] != "libssl3" || body["note"] != "libssl3 → watching source openssl" ||
		!strings.HasPrefix(field[string](t, body, "added_by"), "token:") {
		t.Fatalf("add: %d %v", code, body)
	}
	pkgID := int64(field[float64](t, body, "id"))
	for _, e := range [][2]string{{"cve", " " + strings.ToLower(actiontest.LibxmlUndetermined)}, {"cve", "CVE-2099-0001"}, {"image", "php:*"}} {
		if code, body := add(e[0], e[1]); code != http.StatusCreated {
			t.Fatalf("add %v: %d %v", e, code, body)
		}
	}
	if code, body := add("cve", actiontest.LibxmlUndetermined); code != http.StatusConflict ||
		body["error"] != actiontest.LibxmlUndetermined+" is already on the watchlist" {
		t.Errorf("duplicate: %d %v", code, body)
	}
	if code, body := add("package", "libssl3"); code != http.StatusConflict ||
		body["error"] != "package openssl is already on the watchlist (libssl3 is built from openssl)" {
		t.Errorf("duplicate by its binary package: %d %v", code, body)
	}
	if code, body := add("package", "*"); code != http.StatusBadRequest || !strings.Contains(field[string](t, body, "error"), "nearly everything") {
		t.Errorf("pattern for everything: %d %v", code, body)
	}
	if code, _ := add("host", "web-01"); code != http.StatusBadRequest {
		t.Errorf("unknown kind: %d", code)
	}

	var list WatchlistResponse
	if code := f.get(t, "/api/v1/watchlist/entries", &list); code != http.StatusOK || len(list.Entries) != 4 {
		t.Fatalf("list: %d %+v", code, list)
	}
	status := func(i int) string { return list.Entries[i].Status }
	// openssl: an action on web-01, web-02 and db-01 (its
	// apt-sources action), not installable on app-01 (aptsources failed).
	if e := list.Entries[0]; !e.Computed || e.Hosts != 4 || e.Action != 3 || e.NotInstallable != 1 || !e.WithoutAction ||
		!slices.Equal(e.Sources, []string{"openssl (Debian bookworm)"}) ||
		status(0) != "1 advisory open on 4 hosts: action on 3, fix not installable on 1" {
		t.Errorf("openssl: %+v", e)
	}
	if e := list.Entries[1]; e.Value != actiontest.LibxmlUndetermined || e.Unconfirmed != 4 || status(1) != "open on 4 hosts: unconfirmed on 4" {
		t.Errorf("undetermined CVE: %+v", e)
	}
	if status(2) != "no open finding on the assessed hosts and containers" {
		t.Errorf("CVE without findings: %q", status(2))
	}
	if status(3) != "no running container of this image" {
		t.Errorf("image: %q", status(3))
	}

	// openssl was P2 on web-02 (not in use): watched, P1 on every host.
	var acts ActionsResponse
	f.get(t, "/api/v1/actions", &acts)
	found := false
	for _, a := range acts.Actions {
		if strings.HasPrefix(a.Title, "Upgrade openssl") {
			found = true
			if a.Source != "openssl" {
				t.Errorf("openssl: source %q", a.Source)
			}
			if a.Priority != 1 {
				t.Errorf("openssl: P%d, want P1", a.Priority)
			}
		}
	}
	if !found {
		t.Errorf("no openssl upgrade among the alerts: %+v", acts.Actions)
	}

	var sum SummaryResponse
	f.get(t, "/api/v1/summary", &sum)
	if sum.Watched != (WatchedCount{Entries: 4, WithoutAction: 2}) || !strings.Contains(sum.Sentence, "; 2 watched items without an action;") {
		t.Errorf("summary: %+v %q", sum.Watched, sum.Sentence)
	}

	if code, _, _ := f.do(t, http.MethodDelete, "/api/v1/watchlist/entries/"+fmt.Sprint(pkgID), reader, nil); code != http.StatusForbidden {
		t.Errorf("remove with read only: %d", code)
	}
	if code, body, _ := f.do(t, http.MethodDelete, "/api/v1/watchlist/entries/"+fmt.Sprint(pkgID), f.admin, nil); code != http.StatusOK || body["label"] != "package openssl" {
		t.Errorf("remove: %d %v", code, body)
	}
	if code, _, _ := f.do(t, http.MethodDelete, "/api/v1/watchlist/entries/"+fmt.Sprint(pkgID), f.admin, nil); code != http.StatusNotFound {
		t.Errorf("remove again: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodDelete, "/api/v1/watchlist/entries/x", f.admin, nil); code != http.StatusBadRequest {
		t.Errorf("remove x: %d", code)
	}

	audit, err := f.st.ListAudit(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range audit {
		if strings.HasPrefix(a.Action, "watchlist.") {
			got = append(got, a.Action+" "+a.Detail)
		}
	}
	want := []string{`watchlist.remove {"kind":"package","value":"openssl"}`, `watchlist.add {"kind":"image","value":"php:*"}`,
		`watchlist.add {"kind":"cve","value":"CVE-2099-0001"}`, `watchlist.add {"kind":"cve","value":"` + actiontest.LibxmlUndetermined + `"}`,
		`watchlist.add {"kind":"package","value":"openssl"}`}
	if !slices.Equal(got, want) {
		t.Errorf("audit:\n got %q\nwant %q", got, want)
	}
}

// TestWatchBinary: a binary entry is kept as asked; a name no host has is
// kept as a source name, and the answer says so.
func TestWatchBinary(t *testing.T) {
	f := setup(t)
	f.seed(t)
	add := func(kind, value string) map[string]any {
		t.Helper()
		code, body, _ := f.do(t, http.MethodPost, "/api/v1/watchlist/entries", f.admin, WatchRequest{Kind: kind, Value: value})
		if code != http.StatusCreated {
			t.Fatalf("add %s %s: %d %v", kind, value, code, body)
		}
		return body
	}
	if b := add("binary", "libssl3"); b["label"] != "binary package libssl3" || b["value"] != "libssl3" || b["resolved_from"] != nil || b["note"] != nil {
		t.Errorf("binary: %v", b)
	}
	if b := add("package", "php8.4"); b["value"] != "php8.4" || b["resolved_from"] != nil ||
		b["note"] != "no host has a package called php8.4 yet; watching it as a source package name" {
		t.Errorf("unknown name: %v", b)
	}
	var list WatchlistResponse
	f.get(t, "/api/v1/watchlist/entries", &list)
	if len(list.Entries) != 2 || list.Entries[0].Status != "1 advisory open on 4 hosts: action on 3, fix not installable on 1" {
		t.Errorf("list: %+v", list.Entries)
	}
}

// TestWatchlistImages: an image entry watches the findings in the
// containers of its image; a stopped container is named, not alerted; a
// package entry counts containers next to hosts; the container alert says
// which entries watch it.
func TestWatchlistImages(t *testing.T) {
	f := setup(t)
	fl := f.seed(t)
	if err := actiontest.SeedContainers(t.Context(), f.st, time.Unix(f.now.Load(), 0).UTC(), fl); err != nil {
		t.Fatal(err)
	}
	for _, e := range [][2]string{{"image", "app"}, {"image", "old:*"}, {"image", "redis"}, {"package", "policykit-1"}} {
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/watchlist/entries", f.admin, WatchRequest{Kind: e[0], Value: e[1]}); code != http.StatusCreated {
			t.Fatalf("add %v: %d %v", e, code, body)
		}
	}
	var list WatchlistResponse
	if code := f.get(t, "/api/v1/watchlist/entries", &list); code != http.StatusOK || len(list.Entries) != 4 {
		t.Fatalf("list: %d %+v", code, list)
	}
	var got []string
	for _, e := range list.Entries {
		got = append(got, e.Label+": "+e.Status)
	}
	want := []string{
		"image app: 1 advisory open in 1 container (1 in CISA KEV): pull or rebuild the image of 1 container",
		"image old:*: no running container of this image; 1 stopped container with open findings (no alert)",
		"image redis: no running container of this image",
		"package policykit-1: 1 advisory open on 4 hosts and in 1 container (1 in CISA KEV): action on 3, fix not installable on 1, " +
			"pull or rebuild the image of 1 container; 1 stopped container with open findings (no alert)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("statuses:\n got %q\nwant %q", got, want)
	}
	if e := list.Entries[0]; e.Containers != 1 || e.ContainerFixed != 1 || e.ImageContainers != 1 || e.ImageNotAssessed != 0 ||
		e.WithoutAction || e.KEV != 1 {
		t.Errorf("image app: %+v", e)
	}

	var d ActionDetail
	f.get(t, "/api/v1/actions/"+store.ActionID("image-refresh:app:1.0"), &d)
	if !slices.Contains(d.Reasons, "in CISA KEV since 2022-06-27; on the watchlist: image app, package policykit-1") {
		t.Errorf("image action: %+v", d)
	}
}
