package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// fakeTerm is a terminal with a typed password.
type fakeTerm struct {
	interactive bool
	password    string
	asked       *int
}

func (f fakeTerm) Interactive(io.Reader, io.Writer) bool { return f.interactive }

func (f fakeTerm) ReadPassword(io.Reader) ([]byte, error) {
	*f.asked++
	return []byte(f.password), nil
}

// runRecover runs `tokens recover` with tt as the terminal; stdout and
// stderr apart.
func runRecover(t *testing.T, tt recoverTerm, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newTokensRecoverCmd(tt)
	var out, errOut bytes.Buffer
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	err = cmd.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

// initWithPassword runs init with a chosen admin password, as with Docker
// (separate data and key directories), and returns the configuration, the
// database path and the init token.
func initWithPassword(t *testing.T, password string) (cfg, db, initToken string) {
	t.Helper()
	cfg, data, _ := dockerLikeConfig(t)
	t.Setenv("PROVENUM_FEEDS_OFFLINE", "true")
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	creds := filepath.Join(dir, "c.txt")
	execute(t, "init", "--config", cfg, "--credentials-file", creds, "--admin-password-file", pwFile)
	b, err := os.ReadFile(filepath.Join(dir, "provenum-init-token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, filepath.Join(data, "provenum.db"), strings.TrimSpace(string(b))
}

func auditActions(t *testing.T, db string) []store.AuditEntry {
	t.Helper()
	st, err := store.OpenSQLite(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	a, err := st.ListAudit(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func countTokens(t *testing.T, db string) int {
	t.Helper()
	st, err := store.OpenSQLite(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	toks, err := st.ListTokens(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return len(toks)
}

func whoamiStatus(t *testing.T, url, token string) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// While the server runs (and another connection holds the write lock for a
// moment): a wrong password creates nothing and is audited; the right one
// creates an admin token, audited without its secret, which `login` accepts.
// The init token stays valid.
func TestTokensRecoverWhileServerRuns(t *testing.T) {
	const password = "correct horse battery"
	cfg, db, initToken := initWithPassword(t, password)
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + regexp.MustCompile(`listen: (\S+)`).FindStringSubmatch(string(body))[1]

	ctx, cancel := context.WithCancel(t.Context())
	srv := newRootCmd()
	var logs bytes.Buffer
	srv.SetArgs([]string{"server", "--config", cfg})
	srv.SetOut(io.Discard)
	srv.SetErr(&logs)
	done := make(chan error, 1)
	go func() { done <- srv.ExecuteContext(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server: %v\n%s", err, logs.String())
		}
	})
	up := false
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/healthz", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			up = resp.StatusCode == http.StatusOK
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		t.Fatalf("server not up:\n%s", logs.String())
	}
	tokensBefore := countTokens(t, db)

	asked := 0
	_, _, err = runRecover(t, fakeTerm{interactive: true, password: "wrong password!", asked: &asked}, "--config", cfg)
	if err == nil || !strings.Contains(err.Error(), "wrong password: no token created") || asked != 1 {
		t.Fatalf("wrong password: %v (asked %d)", err, asked)
	}
	if n := countTokens(t, db); n != tokensBefore {
		t.Errorf("wrong password created a token: %d → %d", tokensBefore, n)
	}
	a := auditActions(t, db)
	if a[0].Action != "token.recover.denied" || a[0].Actor != "local" || a[0].Target != "user:admin" ||
		!strings.Contains(a[0].Detail, `"reason":"wrong password"`) || strings.Contains(a[0].Detail, "wrong password!") {
		t.Errorf("denied audit entry: %+v", a[0])
	}

	// Another process holds the write lock for a moment: recover waits.
	locker, err := sql.Open("sqlite", "file:"+db+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locker.Close() }()
	tx, err := locker.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := sql.Open("sqlite", "file:"+db+"?_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Close() }()
	if _, err := probe.ExecContext(ctx, "INSERT INTO audit_log (at, actor, action, target, detail) VALUES (0, 'test', 'probe', '', '')"); err == nil {
		t.Fatal("the write lock is not held")
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = tx.Rollback()
		close(released)
	}()
	out, stderr, err := runRecover(t, fakeTerm{interactive: true, password: password, asked: &asked}, "--config", cfg)
	<-released
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if !strings.Contains(stderr, "Password of admin") || strings.Contains(stderr, password) {
		t.Errorf("prompt: %q", stderr)
	}
	m := regexp.MustCompile(`(?m)^  Admin token:     (pvn_usr_\S+)$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no token shown:\n%s", out)
	}
	token := m[1]
	for _, want := range []string{"New token recovered (ID ", "scopes: admin, plan, read", "provenum login` and paste it",
		"Older tokens stay valid", "provenum tokens list", "provenum tokens revoke ID"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if n := countTokens(t, db); n != tokensBefore+1 {
		t.Errorf("tokens: %d → %d, want one more", tokensBefore, n)
	}
	a = auditActions(t, db)
	if a[0].Action != "token.recover" || a[0].Actor != "local" || !strings.HasPrefix(a[0].Target, "token:") ||
		!strings.Contains(a[0].Detail, `"user":"admin"`) || strings.Contains(a[0].Detail, token) || strings.Contains(a[0].Detail, password) {
		t.Errorf("recover audit entry: %+v", a[0])
	}

	// The running server accepts the new token at once; login stores it.
	t.Setenv("PROVENUM_SERVER", "")
	t.Setenv("PROVENUM_TOKEN", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err = cli(t, token+"\n", "login", "--server", url)
	if err != nil || !strings.Contains(out, "as admin (token recovered), user token, scopes admin, plan, read") {
		t.Fatalf("login with the recovered token: %v\n%s", err, out)
	}
	if out, err := cli(t, "", "tokens", "list"); err != nil || !strings.Contains(out, "bootstrap") || !strings.Contains(out, "recovered") {
		t.Errorf("tokens list with the recovered token: %v\n%s", err, out)
	}
	if code := whoamiStatus(t, url, initToken); code != http.StatusOK {
		t.Errorf("init token after recover: HTTP %d, want it still valid", code)
	}
}

// Without a terminal on standard input or output, recover stops before it
// asks for the password or touches the database.
func TestTokensRecoverNeedsTerminal(t *testing.T) {
	cfg, db, _ := initWithPassword(t, "correct horse battery")
	tokens, audit := countTokens(t, db), len(auditActions(t, db))
	asked := 0
	_, _, err := runRecover(t, fakeTerm{interactive: false, password: "correct horse battery", asked: &asked}, "--config", cfg)
	if err == nil || !strings.Contains(err.Error(), "standard input or output is not one") || !strings.Contains(err.Error(), "without -T") {
		t.Fatalf("no terminal: %v", err)
	}
	if asked != 0 {
		t.Error("asked for the password without a terminal")
	}
	// The real command, with standard input and output that are no terminal.
	if _, err := runErr("tokens", "recover", "--config", cfg); err == nil || !strings.Contains(err.Error(), "not one") {
		t.Fatalf("pipe: %v", err)
	}
	if countTokens(t, db) != tokens || len(auditActions(t, db)) != audit {
		t.Error("recover without a terminal changed the database")
	}
}

// Before init no database is created; an unknown user is named.
func TestTokensRecoverRefusals(t *testing.T) {
	cfg, data, _ := dockerLikeConfig(t)
	asked := 0
	tt := fakeTerm{interactive: true, password: "correct horse battery", asked: &asked}
	if _, _, err := runRecover(t, tt, "--config", cfg); err == nil || !strings.Contains(err.Error(), "docker compose run --rm provenum init") {
		t.Fatalf("before init: %v", err)
	}
	if _, err := os.Stat(filepath.Join(data, "provenum.db")); !os.IsNotExist(err) {
		t.Errorf("recover created a database: %v", err)
	}
	cfg, _, _ = initWithPassword(t, "correct horse battery")
	if _, _, err := runRecover(t, tt, "--config", cfg, "--user", "root"); err == nil || !strings.Contains(err.Error(), `no user "root"`) {
		t.Errorf("unknown user: %v", err)
	}
	if asked != 0 {
		t.Error("asked for a password although nothing could be recovered")
	}
}
