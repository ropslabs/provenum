package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// browser is a client with a cookie jar, as a browser keeps the session.
type browser struct {
	f    *fixture
	http *http.Client
}

func newBrowser(t *testing.T, f *fixture) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := *f.srv.Client()
	c.Jar = jar
	return &browser{f: f, http: &c}
}

// result is what a test reads of a response.
type result struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

func (r result) Cookies() []*http.Cookie { return r.cookies }

// str reads a string field of a JSON object.
func str(m map[string]any, keys ...string) string {
	var v any = m
	for _, k := range keys {
		o, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = o[k]
	}
	s, _ := v.(string)
	return s
}

// do sends a request with the CSRF header when csrf is true.
func (b *browser) do(t *testing.T, method, path string, csrf bool, body any) (result, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, b.f.srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if csrf {
		req.Header.Set(csrfHeader, "1")
	}
	resp, err := b.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return result{StatusCode: resp.StatusCode, Header: resp.Header, cookies: resp.Cookies()}, m
}

func (b *browser) login(t *testing.T, name, password string) (result, map[string]any) {
	t.Helper()
	return b.do(t, http.MethodPost, "/api/v1/session", true, loginRequest{Name: name, Password: password})
}

func TestSessionLogin(t *testing.T) {
	f := setup(t)
	b := newBrowser(t, f)

	for _, tc := range []struct{ name, password string }{{"admin", "wrong"}, {"nobody", adminPassword}} {
		if resp, body := b.login(t, tc.name, tc.password); resp.StatusCode != http.StatusUnauthorized || body["error"] != "wrong user name or password" {
			t.Errorf("login %s: %d %v", tc.name, resp.StatusCode, body)
		}
	}
	if resp, _ := b.do(t, http.MethodPost, "/api/v1/session", false, loginRequest{Name: "admin", Password: adminPassword}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("login without the CSRF header: %d", resp.StatusCode)
	}

	resp, body := b.login(t, "admin", adminPassword)
	if resp.StatusCode != http.StatusOK || str(body, "user", "name") != "admin" {
		t.Fatalf("login: %d %v", resp.StatusCode, body)
	}
	var ck *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			ck = c
		}
	}
	// httptest serves 127.0.0.1 over plain HTTP: no Secure flag there.
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Secure || ck.Path != "/" || len(ck.Value) < 40 {
		t.Fatalf("cookie %+v", ck)
	}

	// The session reads and may change the watchlist (plan); an admin's
	// session may also add hosts (host-setup, ADR 0019). Never admin.
	resp, who := b.do(t, http.MethodGet, "/api/v1/whoami", false, nil)
	if resp.StatusCode != http.StatusOK || str(who, "user", "name") != "admin" || who["session"] == nil || who["token"] != nil {
		t.Fatalf("whoami: %d %v", resp.StatusCode, who)
	}
	if sc := joinAny(who["scopes"]); sc != "read,plan,host-setup" {
		t.Errorf("scopes %v", sc)
	}
	if resp, _ := b.do(t, http.MethodGet, "/api/v1/summary", false, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("summary: %d", resp.StatusCode)
	}
	if resp, _ := b.do(t, http.MethodGet, "/api/v1/tokens", false, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("admin endpoint with a session: %d", resp.StatusCode)
	}
	if resp, body := b.do(t, http.MethodPost, "/api/v1/watchlist/entries", true, WatchRequest{Kind: "cve", Value: "CVE-2024-4577"}); resp.StatusCode != http.StatusCreated ||
		!strings.HasPrefix(str(body, "added_by"), "session:") {
		t.Errorf("watchlist with a session: %d %v", resp.StatusCode, body)
	}
	if resp, _ := b.do(t, http.MethodPost, "/api/v1/watchlist/entries", false, WatchRequest{Kind: "cve", Value: "CVE-2021-44228"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("watchlist without the CSRF header: %d", resp.StatusCode)
	}
	// CSRF: a change without the header is refused before routing.
	if resp, body := b.do(t, http.MethodDelete, "/api/v1/session", false, nil); resp.StatusCode != http.StatusForbidden ||
		!strings.Contains(str(body, "error"), csrfHeader) {
		t.Errorf("logout without the CSRF header: %d %v", resp.StatusCode, body)
	}

	// A bearer token wins over the cookie; whoami shows the token.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+"/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+f.admin)
	if code, m := send(t, b.http, req); code != http.StatusOK || m["token"] == nil || m["session"] != nil {
		t.Errorf("token with cookie: %d %v", code, m)
	}

	// Logout ends the session for good.
	if resp, _ := b.do(t, http.MethodDelete, "/api/v1/session", true, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	old := &http.Cookie{Name: sessionCookie, Value: ck.Value}
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+"/api/v1/summary", nil)
	req.AddCookie(old)
	if code, _ := send(t, f.srv.Client(), req); code != http.StatusUnauthorized {
		t.Errorf("old cookie after logout: %d", code)
	}
}

func TestSessionExpires(t *testing.T) {
	f := setup(t)
	b := newBrowser(t, f)
	if resp, _ := b.login(t, "admin", adminPassword); resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	f.now.Add(int64((sessionTTL - time.Second) / time.Second))
	if resp, _ := b.do(t, http.MethodGet, "/api/v1/summary", false, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("before expiry: %d", resp.StatusCode)
	}
	f.now.Add(1)
	if resp, body := b.do(t, http.MethodGet, "/api/v1/summary", false, nil); resp.StatusCode != http.StatusUnauthorized ||
		body["error"] != "not logged in, or the session expired" {
		t.Errorf("after expiry: %d %v", resp.StatusCode, body)
	}
}

func TestSecureCookie(t *testing.T) {
	for host, secure := range map[string]bool{"127.0.0.1:8080": false, "localhost": false, "[::1]:443": false,
		"provenum.example:8443": true, "192.0.2.1": true} {
		r, _ := http.NewRequest(http.MethodGet, "http://"+host+"/", nil) //nolint:noctx // only the request's fields are read
		if got := sessionCookieFor(r, "v").Secure; got != secure {
			t.Errorf("%s: Secure %v", host, got)
		}
	}
}

func TestUI(t *testing.T) {
	ui := fstest.MapFS{
		"index.html":          {Data: []byte("<!doctype html><title>Provenum</title>")},
		"static/app-1a2b.js":  {Data: []byte("console.log(1)")},
		"favicon.svg":         {Data: []byte("<svg/>")},
		"static/sub/.keep":    {Data: nil},
		"static/sub/deep.css": {Data: []byte("a{}")},
	}
	f := setup(t, func(o *Options) { o.UI = ui })
	get := func(p string) (result, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+p, nil)
		resp, err := f.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return result{StatusCode: resp.StatusCode, Header: resp.Header}, string(raw)
	}
	// Every other path is a page of the app's router.
	for _, p := range []string{"/", "/index.html", "/actions", "/actions/a1b2c3", "/where", "/assets", "/assets/hosts/web-01"} {
		resp, body := get(p)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<title>Provenum</title>") ||
			!strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s: %d %q %v", p, resp.StatusCode, body, resp.Header)
		}
	}
	if resp, body := get("/static/app-1a2b.js"); resp.StatusCode != http.StatusOK || body != "console.log(1)" ||
		!strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("asset: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	for _, p := range []string{"/static/gone.js", "/static/sub"} {
		if resp, _ := get(p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := get("/favicon.svg"); resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("favicon: %d %v", resp.StatusCode, resp.Header)
	}
	// The API stays behind authentication.
	if resp, _ := get("/api/v1/summary"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("API without login: %d", resp.StatusCode)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, f.srv.URL+"/", nil)
	if code, _ := send(t, f.srv.Client(), req); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: %d", code)
	}
}

// send runs req and returns its status and JSON body.
func send(t *testing.T, c *http.Client, req *http.Request) (int, map[string]any) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}
