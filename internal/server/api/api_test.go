package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// adminPassword is the password of the fixture's admin user.
const adminPassword = "correct horse battery staple"

type fixture struct {
	srv   *httptest.Server
	api   *Server
	st    *store.SQLite
	admin string // secret of the bootstrap admin token
	now   *atomic.Int64
	keys  *fakeKeys
	feeds *fakeFeeds
	// changed records HostChanged calls (host IDs).
	changedMu sync.Mutex
	changed   []string
}

func (f *fixture) hostsChanged() []string {
	f.changedMu.Lock()
	defer f.changedMu.Unlock()
	return slices.Clone(f.changed)
}

func setup(t *testing.T, opts ...func(*Options)) *fixture {
	t.Helper()
	st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{st: st, now: &atomic.Int64{}, keys: &fakeKeys{offers: map[string][]gossh.PublicKey{}}, feeds: &fakeFeeds{}}
	f.now.Store(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC).Unix())
	now := func() time.Time { return time.Unix(f.now.Load(), 0).UTC() }

	tok, secret, err := auth.NewToken(auth.NewTokenRequest{Name: "bootstrap", Kind: store.TokenUser,
		Scopes: []auth.Scope{auth.ScopeRead, auth.ScopePlan, auth.ScopeAdmin}, UserID: "u1"}, now())
	if err != nil {
		t.Fatal(err)
	}
	// Cheap argon2id parameters: the hash records them.
	pwHash, err := auth.HashPassword(adminPassword, auth.Argon2Params{Memory: 64, Time: 1, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	err = st.Bootstrap(context.Background(), store.Bootstrap{
		Admin:  store.User{ID: "u1", Name: "admin", PasswordHash: pwHash, IsAdmin: true, CreatedAt: now()},
		Token:  tok,
		SSHKey: store.SSHKey{ID: "k1", Name: "default", PublicKey: strings.TrimSpace(string(gossh.MarshalAuthorizedKey(newKey(t)))) + " provenum", PrivateEnc: []byte{1}, CreatedAt: now()},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.admin = secret
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	o := Options{Now: now, Keys: f.keys, Feeds: f.feeds,
		Ingest:      ingest.New(st, log, ingest.Options{Now: now}),
		HostChanged: func(id string) { f.changedMu.Lock(); f.changed = append(f.changed, id); f.changedMu.Unlock() },
		// The server recomputes in the background; here at once.
		HostsChanged: func() {
			svc := actions.New(st, log, actions.Options{Now: now, Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
			if _, err := svc.Recompute(context.Background()); err != nil {
				t.Errorf("recompute actions: %v", err)
			}
		}}
	for _, opt := range opts {
		opt(&o)
	}
	f.api = New(st, log, o)
	f.srv = httptest.NewServer(f.api.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) do(t *testing.T, method, path, token string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, f.srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s %s: non-JSON body %q", method, path, raw)
		}
	}
	return resp.StatusCode, m, resp.Header
}

func (f *fixture) createToken(t *testing.T, by string, req CreateTokenRequest) (int, map[string]any) {
	t.Helper()
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/tokens", by, req)
	return code, body
}

func TestOpenEndpoints(t *testing.T) {
	f := setup(t)
	code, body, h := f.do(t, http.MethodGet, "/healthz", "", nil)
	if code != http.StatusOK || body["status"] != "ok" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("healthz: %d %v", code, body)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/healthz", "", nil); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz: %d", code)
	}
	// Without a token every other API path is 401, existing or not: no route discovery.
	for _, p := range []string{"/api", "/api/", "/api/v1/whoami", "/api/v1/tokens", "/api/v1/nope", "/api/v1/session"} {
		code, _, h := f.do(t, http.MethodGet, p, "", nil)
		if code != http.StatusUnauthorized || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("GET %s without token: %d", p, code)
		}
	}
	// Other paths are the web UI's; this server has none and says so.
	for _, p := range []string{"/", "/healthz/x", "/actions"} {
		code, body, _ := f.do(t, http.MethodGet, p, "", nil)
		if code != http.StatusNotFound || body["error"] != noUI {
			t.Errorf("GET %s without a UI: %d %v", p, code, body)
		}
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/nope", f.admin, nil); code != http.StatusNotFound {
		t.Errorf("unknown path with token: %d", code)
	}
}

func TestHealthzReportsDatabaseFailure(t *testing.T) {
	f := setup(t)
	_ = f.st.Close()
	if code, body, _ := f.do(t, http.MethodGet, "/healthz", "", nil); code != http.StatusServiceUnavailable || body["status"] != "unavailable" {
		t.Errorf("healthz with closed db: %d %v", code, body)
	}
}

func TestRejectedTokens(t *testing.T) {
	f := setup(t)
	for name, tok := range map[string]string{
		"garbage":   "hello",
		"checksum":  f.admin[:len(f.admin)-7] + "aaaaaaa",
		"old shape": "prov_" + strings.Repeat("A", 43),
		"truncated": f.admin[:len(f.admin)-1],
	} {
		if code, _, _ := f.do(t, http.MethodGet, "/api/v1/whoami", tok, nil); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+"/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Basic "+f.admin)
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("non-bearer scheme: %d", resp.StatusCode)
	}
}

func TestWhoami(t *testing.T) {
	f := setup(t)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/whoami", f.admin, nil)
	if code != http.StatusOK {
		t.Fatalf("%d %v", code, body)
	}
	if field[string](t, body, "token", "name") != "bootstrap" || field[string](t, body, "user", "name") != "admin" {
		t.Errorf("%v", body)
	}
	if strings.Contains(mustJSON(body), f.admin) {
		t.Error("whoami echoes the secret")
	}
}

func TestTokenLifecycleAndScopes(t *testing.T) {
	f := setup(t)

	// An AI token can never get approve, and an admin token cannot hand out
	// scopes it does not carry itself.
	if code, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "claude", Kind: "ai", Scopes: []string{"read", "approve"}}); code != http.StatusBadRequest {
		t.Errorf("ai+approve: %d %v", code, body)
	}
	if code, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "me", Scopes: []string{"approve"}}); code != http.StatusForbidden {
		t.Errorf("granting a scope the caller lacks: %d %v", code, body)
	}
	if code, _ := f.createToken(t, f.admin, CreateTokenRequest{Name: "h", Kind: "ingest", Scopes: []string{"ingest"}}); code != http.StatusBadRequest {
		t.Errorf("ingest via API: %d", code)
	}
	if code, _ := f.createToken(t, f.admin, CreateTokenRequest{Name: "x", Scopes: []string{"root"}}); code != http.StatusBadRequest {
		t.Errorf("unknown scope: %d", code)
	}
	if code, _ := f.createToken(t, f.admin, CreateTokenRequest{Name: "x", Scopes: []string{"read"}, ExpiresIn: "-1h"}); code != http.StatusBadRequest {
		t.Errorf("negative expiry: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/tokens", f.admin, `{"name":"x","scopes":["read"],"admin":true}`); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/tokens", f.admin, `{"name":"`+strings.Repeat("x", 2<<20)+`"}`); code != http.StatusBadRequest {
		t.Errorf("oversized body: %d", code)
	}

	code, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "claude", Kind: "ai", Scopes: []string{"read", "plan"}, ExpiresIn: "24h"})
	if code != http.StatusCreated {
		t.Fatalf("create ai token: %d %v", code, body)
	}
	aiSecret := field[string](t, body, "secret")
	aiID := field[string](t, body, "token", "id")

	// The AI token reads, but cannot administer.
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/whoami", aiSecret, nil); code != http.StatusOK {
		t.Errorf("ai whoami: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/tokens", aiSecret, nil); code != http.StatusForbidden {
		t.Errorf("ai lists tokens: %d", code)
	}
	if code, _ := f.createToken(t, aiSecret, CreateTokenRequest{Name: "escalate", Scopes: []string{"read"}}); code != http.StatusForbidden {
		t.Errorf("ai creates tokens: %d", code)
	}

	// Listing never shows secrets; last use is recorded.
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/tokens", f.admin, nil)
	tokens := field[[]any](t, body, "tokens")
	if code != http.StatusOK || len(tokens) != 2 || strings.Contains(mustJSON(body), aiSecret) {
		t.Fatalf("list: %d %v", code, body)
	}
	for _, tk := range tokens {
		if field[string](t, tk, "id") == aiID && field[any](t, tk, "last_used_at") == nil {
			t.Error("last use of the ai token not recorded")
		}
	}

	// Expiry.
	f.now.Add(int64(24 * time.Hour / time.Second))
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/whoami", aiSecret, nil); code != http.StatusUnauthorized {
		t.Errorf("expired token: %d", code)
	}

	// Revocation, audited.
	code, body = f.createToken(t, f.admin, CreateTokenRequest{Name: "cli", Scopes: []string{"read"}})
	if code != http.StatusCreated {
		t.Fatal(code)
	}
	cliSecret, cliID := field[string](t, body, "secret"), field[string](t, body, "token", "id")
	if code, _, _ := f.do(t, http.MethodDelete, "/api/v1/tokens/"+cliID, f.admin, nil); code != http.StatusNoContent {
		t.Fatalf("revoke: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/whoami", cliSecret, nil); code != http.StatusUnauthorized {
		t.Errorf("revoked token: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodDelete, "/api/v1/tokens/nope", f.admin, nil); code != http.StatusNotFound {
		t.Errorf("revoke unknown: %d", code)
	}
	audit, err := f.st.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
		if strings.Contains(a.Detail, "pvn_") {
			t.Errorf("secret in audit log: %+v", a)
		}
	}
	if strings.Join(actions, ",") != "token.revoke,token.create,token.create" {
		t.Errorf("audit: %v", actions)
	}
}

func TestServeShutsDownGracefully(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "done")
	})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() { served <- Serve(ctx, log, h, ServeOptions{Listener: ln, ShutdownTimeout: 5 * time.Second}) }()

	got := make(chan string, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		got <- string(b)
	}()
	<-started
	cancel() // SIGTERM while a request is running
	if body := <-got; body != "done" {
		t.Errorf("in-flight request: %q", body)
	}
	if err := <-served; err != nil {
		t.Errorf("serve: %v", err)
	}
	if _, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", ln.Addr().String()); err == nil {
		t.Error("still accepting connections after shutdown")
	}
}

// field walks JSON objects along path and returns the value as T.
func field[T any](t *testing.T, v any, path ...string) T {
	t.Helper()
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("not an object at %q: %v", k, v)
		}
		v = m[k]
	}
	if v == nil {
		var zero T
		return zero
	}
	out, ok := v.(T)
	if !ok {
		t.Fatalf("%v: %T, want %T", path, v, out)
	}
	return out
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A stored token whose kind differs from the kind its prefix names is never
// honoured (it would take tampering with the database).
func TestTokenPrefixMustMatchKind(t *testing.T) {
	f := setup(t)
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	tok, secret, err := auth.NewToken(auth.NewTokenRequest{Name: "user", Kind: store.TokenUser, Scopes: []auth.Scope{auth.ScopeRead}, UserID: "u1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	tok.Kind = store.TokenAI // pvn_usr_ secret stored as an AI token
	if err := f.st.CreateToken(context.Background(), tok, store.AuditEntry{At: now, Actor: "test", Action: "token.create"}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/whoami", secret, nil); code != http.StatusUnauthorized {
		t.Errorf("mismatched kind: %d", code)
	}
}
