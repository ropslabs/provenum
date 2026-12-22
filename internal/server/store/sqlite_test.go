package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTest(t *testing.T) (*SQLite, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "provenum.db")
	s, err := OpenSQLite(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

func bootstrap() Bootstrap {
	return Bootstrap{
		Admin: User{ID: "u1", Name: "admin", PasswordHash: "$argon2id$x", IsAdmin: true, CreatedAt: t0},
		Token: Token{ID: "t1", Name: "bootstrap", Kind: TokenUser, Scopes: []string{"read", "admin", "plan"},
			SecretHash: []byte("hash-1"), Hint: "pvn_usr_abcdef", UserID: "u1", CreatedAt: t0},
		SSHKey: SSHKey{ID: "k1", Name: "default", PublicKey: "ssh-ed25519 AAAA provenum", PrivateEnc: []byte{1, 2, 3}, CreatedAt: t0},
		Audit:  []AuditEntry{{At: t0, Actor: "system", Action: "init", Target: "user:admin"}},
	}
}

func TestOpenCreatesPrivateFileAndMigratesOnce(t *testing.T) {
	s, path := openTest(t)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("database mode %v, want 0600", fi.Mode().Perm())
	}
	var mode string
	if err := s.w.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Errorf("journal_mode %q (%v), want wal", mode, err)
	}
	_ = s.Close()

	s2, err := OpenSQLite(context.Background(), path) // second open: nothing to apply
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	files, _ := fs.Glob(migrations, "migrations/*.sql")
	var n int
	if err := s2.r.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM schema_migrations").Scan(&n); err != nil || n != len(files) || n < 2 {
		t.Errorf("migrations recorded: %d of %d (%v)", n, len(files), err)
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	s, path := openTest(t)
	if _, err := s.w.ExecContext(t.Context(), "INSERT INTO schema_migrations (version, applied_at) VALUES (999, 0)"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	_, err := OpenSQLite(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "newer than this provenum supports") {
		t.Fatalf("got %v", err)
	}
}

func TestReadPoolIsReadOnly(t *testing.T) {
	s, _ := openTest(t)
	if _, err := s.r.ExecContext(t.Context(), "INSERT INTO audit_log (at, actor, action) VALUES (1, 'x', 'y')"); err == nil {
		t.Fatal("read pool accepted a write")
	}
}

func TestBootstrapOnce(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if ok, _ := s.Initialised(ctx); ok {
		t.Fatal("empty database reported initialised")
	}
	if err := s.Bootstrap(ctx, bootstrap()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Initialised(ctx); !ok {
		t.Fatal("not initialised after bootstrap")
	}
	b := bootstrap()
	b.Admin.ID, b.Admin.Name, b.Token.ID, b.Token.SecretHash, b.SSHKey.ID, b.SSHKey.Name = "u2", "other", "t2", []byte("h2"), "k2", "k2"
	if err := s.Bootstrap(ctx, b); !errors.Is(err, ErrAlreadyInitialised) {
		t.Fatalf("second bootstrap: %v", err)
	}

	u, err := s.UserByName(ctx, "admin")
	if err != nil || u.ID != "u1" || !u.IsAdmin || !u.CreatedAt.Equal(t0) {
		t.Fatalf("user: %+v %v", u, err)
	}
	if _, err := s.UserByID(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}
	k, err := s.SSHKeyByName(ctx, "default")
	if err != nil || k.PublicKey != "ssh-ed25519 AAAA provenum" || string(k.PrivateEnc) != "\x01\x02\x03" {
		t.Fatalf("ssh key: %+v %v", k, err)
	}
	tok, err := s.TokenByHash(ctx, []byte("hash-1"))
	if err != nil || tok.ID != "t1" || strings.Join(tok.Scopes, ",") != "admin,plan,read" || !tok.ExpiresAt.IsZero() {
		t.Fatalf("token: %+v %v", tok, err)
	}
	audit, err := s.ListAudit(ctx, 10)
	if err != nil || len(audit) != 1 || audit[0].Action != "init" {
		t.Fatalf("audit: %+v %v", audit, err)
	}
}

// A failed bootstrap leaves nothing behind: it is one transaction.
func TestBootstrapIsAtomic(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	b := bootstrap()
	b.Token.Kind = "bogus" // violates the CHECK constraint after the user was inserted
	if err := s.Bootstrap(ctx, b); err == nil {
		t.Fatal("expected an error")
	}
	if ok, _ := s.Initialised(ctx); ok {
		t.Fatal("partial bootstrap left a user behind")
	}
}

func TestTokenConstraints(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if err := s.Bootstrap(ctx, bootstrap()); err != nil {
		t.Fatal(err)
	}
	for i, tok := range []Token{
		{Kind: TokenAI, Scopes: []string{"read", "approve"}},                  // AI can never approve
		{Kind: TokenIngest, Scopes: []string{"ingest"}},                       // ingest needs a host
		{Kind: TokenIngest, Scopes: []string{"ingest", "read"}, HostID: "h1"}, // ingest only
	} {
		tok.ID, tok.Name, tok.SecretHash, tok.CreatedAt = fmt.Sprint("c", i), "x", []byte(fmt.Sprint("ch", i)), t0
		if err := s.CreateToken(ctx, tok, AuditEntry{At: t0, Actor: "test", Action: "token.create"}); err == nil {
			t.Errorf("%d: %+v accepted by the database", i, tok)
		}
	}
}

func TestTokenLifecycle(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if err := s.Bootstrap(ctx, bootstrap()); err != nil {
		t.Fatal(err)
	}
	exp := t0.Add(24 * time.Hour)
	ai := Token{ID: "t2", Name: "claude", Kind: TokenAI, Scopes: []string{"read", "plan"}, SecretHash: []byte("hash-2"),
		Hint: "pvn_usr_defghi", UserID: "u1", CreatedAt: t0, ExpiresAt: exp}
	if err := s.CreateToken(ctx, ai, AuditEntry{At: t0, Actor: "user:admin", Action: "token.create", Target: "t2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, ai, AuditEntry{At: t0, Actor: "user:admin", Action: "token.create"}); err == nil {
		t.Fatal("duplicate token accepted")
	}
	list, err := s.ListTokens(ctx)
	if err != nil || len(list) != 2 || list[1].ID != "t2" || !list[1].ExpiresAt.Equal(exp) {
		t.Fatalf("list: %+v %v", list, err)
	}

	// Touch: recorded once per interval.
	if err := s.TouchToken(ctx, "t2", t0.Add(time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchToken(ctx, "t2", t0.Add(90*time.Second), time.Minute); err != nil {
		t.Fatal(err)
	}
	got, _ := s.TokenByHash(ctx, []byte("hash-2"))
	if !got.LastUsedAt.Equal(t0.Add(time.Minute)) {
		t.Errorf("last used %v, want the first touch within the interval", got.LastUsedAt)
	}

	audit := AuditEntry{At: t0, Actor: "user:admin", Action: "token.revoke", Target: "t2"}
	if err := s.RevokeToken(ctx, "t2", t0.Add(time.Hour), audit); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeToken(ctx, "t2", t0.Add(2*time.Hour), audit); err != nil {
		t.Fatalf("revoking twice: %v", err)
	}
	got, _ = s.TokenByHash(ctx, []byte("hash-2"))
	if !got.RevokedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("revoked at %v", got.RevokedAt)
	}
	if err := s.RevokeToken(ctx, "nope", t0, audit); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}
	entries, _ := s.ListAudit(ctx, 10)
	if len(entries) != 3 || entries[0].Action != "token.revoke" { // init, create, revoke (once)
		t.Errorf("audit: %+v", entries)
	}
}

// Concurrent writers are serialised by the single write connection instead
// of failing with SQLITE_BUSY.
func TestConcurrentWrites(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if err := s.Bootstrap(ctx, bootstrap()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 400) // two results per writer
	for i := range 200 {
		wg.Go(func() {
			tok := Token{ID: fmt.Sprint("w", i), Name: "w", Kind: TokenUser, Scopes: []string{"read"},
				SecretHash: []byte(fmt.Sprint("wh", i)), Hint: "h", CreatedAt: t0}
			errs <- s.CreateToken(ctx, tok, AuditEntry{At: t0, Actor: "test", Action: "token.create"})
			_, err := s.ListTokens(ctx)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	list, _ := s.ListTokens(ctx)
	if len(list) != 201 {
		t.Errorf("%d tokens", len(list))
	}
}

// AppendAudit writes one entry on its own; ListAudit shows it first.
func TestAppendAudit(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if err := s.Bootstrap(ctx, bootstrap()); err != nil {
		t.Fatal(err)
	}
	a := AuditEntry{At: t0.Add(time.Minute), Actor: "local", Action: "token.recover.denied", Target: "user:admin", Detail: `{"reason":"wrong password"}`}
	if err := s.AppendAudit(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListAudit(ctx, 10)
	if err != nil || len(got) != 2 || got[0] != a {
		t.Fatalf("audit: %+v %v", got, err)
	}
}
