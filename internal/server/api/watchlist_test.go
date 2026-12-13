package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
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
	code, body := add("package", "libssl3")
	if code != http.StatusCreated || body["label"] != "package libssl3" || body["computed"] != false ||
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
	// libssl3 (openssl): an action on web-01, web-02 and db-01 (its
	// apt-sources action), not installable on app-01 (aptsources failed).
	if e := list.Entries[0]; !e.Computed || e.Hosts != 4 || e.Action != 3 || e.NotInstallable != 1 || !e.WithoutAction ||
		!slices.Equal(e.Sources, []string{"openssl (Debian bookworm)"}) ||
		status(0) != "1 advisory open on 4 hosts: action on 3, fix not installable on 1" {
		t.Errorf("libssl3: %+v", e)
	}
	if e := list.Entries[1]; e.Value != actiontest.LibxmlUndetermined || e.Unconfirmed != 4 || status(1) != "open on 4 hosts: unconfirmed on 4" {
		t.Errorf("undetermined CVE: %+v", e)
	}
	if status(2) != "no open finding on the assessed hosts" {
		t.Errorf("CVE without findings: %q", status(2))
	}
	if status(3) != "not assessed yet: container packages are not matched yet" {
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
	if code, body, _ := f.do(t, http.MethodDelete, "/api/v1/watchlist/entries/"+fmt.Sprint(pkgID), f.admin, nil); code != http.StatusOK || body["label"] != "package libssl3" {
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
	want := []string{`watchlist.remove {"kind":"package","value":"libssl3"}`, `watchlist.add {"kind":"image","value":"php:*"}`,
		`watchlist.add {"kind":"cve","value":"CVE-2099-0001"}`, `watchlist.add {"kind":"cve","value":"` + actiontest.LibxmlUndetermined + `"}`,
		`watchlist.add {"kind":"package","value":"libssl3"}`}
	if !slices.Equal(got, want) {
		t.Errorf("audit:\n got %q\nwant %q", got, want)
	}
}
