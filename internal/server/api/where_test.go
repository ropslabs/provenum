package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/where"
)

// TestWhere: GET /api/v1/where answers with the scope read; a search that
// cannot run is a 400 with the reason.
func TestWhere(t *testing.T) {
	f := setup(t)
	f.seed(t)
	code, tok := f.createToken(t, f.admin, CreateTokenRequest{Name: "reader", Scopes: []string{"read"}})
	if code != http.StatusCreated {
		t.Fatalf("token: %d", code)
	}
	reader := field[string](t, tok, "secret")
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/where?q="+url.QueryEscape(actiontest.OpenSSLCVE), reader, nil)
	if code != http.StatusOK || body["kind"] != "cve" || body["query"] != actiontest.OpenSSLCVE {
		t.Fatalf("cve: %d %v", code, body)
	}

	var r WhereResponse
	if code := f.get(t, "/api/v1/where?q=libssl3&version=3.0.23", &r); code != http.StatusOK {
		t.Fatalf("libssl3: %d", code)
	}
	if r.Kind != where.KindName || r.Version != "3.0.23" || len(r.Matches) != 4 || r.Hosts != 4 || r.NotInstalled != 0 {
		t.Fatalf("libssl3: %+v", r)
	}
	if m := r.Matches[0]; m.Name != "openssl" || m.Compare != "<" || m.Packages[0].Name != "libssl3" {
		t.Errorf("match: %+v", m)
	}
	for q, want := range map[string]string{"": "search for a package", "*": "nearly everything", "a%20b%20c": "one name"} {
		code, body, _ := f.do(t, http.MethodGet, "/api/v1/where?q="+q, reader, nil)
		if code != http.StatusBadRequest || !strings.Contains(field[string](t, body, "error"), want) {
			t.Errorf("q=%q: %d %v", q, code, body)
		}
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/where?q=php", "", nil); code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", code)
	}
}
