package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/store"
)

var cheap = auth.Argon2Params{Memory: 64, Time: 1, Threads: 1}

func opts(t *testing.T, sys System) Options {
	t.Helper()
	return Options{
		DataDir:   filepath.Join(t.TempDir(), "data"),
		AdminName: "admin",
		MasterKey: KeyAuto,
		Argon2:    cheap,
		Now:       func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) },
		Sys:       sys,
	}
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestInitFileModeAsUser(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	res, err := Init(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.MasterKey != KeyFile || res.DropIn != "" || res.GeneratedPassword == "" || !auth.LooksLikeToken(res.Token) {
		t.Fatalf("%+v", res)
	}
	if strings.Join(res.TokenScopes, ",") != "admin,plan,read" {
		t.Errorf("bootstrap token scopes %v: it must not carry approve", res.TokenScopes)
	}
	if !strings.HasPrefix(res.AuthorizedKeys, secrets.ForcedCommand+" ssh-ed25519 ") {
		t.Errorf("authorized_keys line %q", res.AuthorizedKeys)
	}
	if m := mode(t, o.DataDir); m != 0o700 {
		t.Errorf("data dir mode %v", m)
	}
	for _, f := range []string{"master.key", "provenum.db"} {
		if m := mode(t, filepath.Join(o.DataDir, f)); m != 0o600 {
			t.Errorf("%s mode %v", f, m)
		}
	}

	// Everything init stored works together.
	ctx := context.Background()
	key, _, err := secrets.LoadMasterKey(o.DataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(ctx, filepath.Join(o.DataDir, "provenum.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	k, err := st.SSHKeyByName(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.SSHSigner(key, k); err != nil {
		t.Errorf("SSH key does not open with the stored master key: %v", err)
	}
	u, err := st.UserByName(ctx, "admin")
	if err != nil || !u.IsAdmin {
		t.Fatalf("admin: %+v %v", u, err)
	}
	if err := auth.VerifyPassword(res.GeneratedPassword, u.PasswordHash); err != nil {
		t.Errorf("generated password does not verify: %v", err)
	}
	tok, err := st.TokenByHash(ctx, auth.HashToken(res.Token))
	if err != nil || tok.UserID != u.ID {
		t.Fatalf("token: %+v %v", tok, err)
	}
	audit, _ := st.ListAudit(ctx, 10)
	if len(audit) != 3 {
		t.Errorf("audit: %+v", audit)
	}
	for _, a := range audit {
		if strings.Contains(a.Detail, res.Token) || strings.Contains(a.Detail, res.GeneratedPassword) {
			t.Errorf("secret in audit log: %+v", a)
		}
	}
}

func TestInitRefusesSecondRun(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	if _, err := Init(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(o.DataDir, "master.key"))
	if _, err := Init(context.Background(), o); !errors.Is(err, ErrAlreadyInitialised) {
		t.Fatalf("second init: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(o.DataDir, "master.key"))
	if string(before) != string(after) {
		t.Fatal("second init replaced the master key")
	}
}

func TestInitReportsLeftoverKey(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := secrets.WriteKeyFile(filepath.Join(o.DataDir, "master.key"), secrets.GenerateKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "failed init") {
		t.Fatalf("leftover key: %v", err)
	}
}

func TestInitRejects(t *testing.T) {
	for name, tt := range map[string]struct {
		edit func(*Options)
		want string
	}{
		"admin name":        {func(o *Options) { o.AdminName = "Admin User" }, "admin name"},
		"short password":    {func(o *Options) { o.AdminPassword = "short" }, "at least 12"},
		"relative data dir": {func(o *Options) { o.DataDir = "data" }, "absolute path"},
		"unknown key mode":  {func(o *Options) { o.MasterKey = "tpm" }, "--master-key"},
		"systemd as user":   {func(o *Options) { o.MasterKey = KeySystemd }, "needs root"},
		"service user":      {func(o *Options) { o.ServiceUser = "provenum" }, "needs root"},
		"open data dir": {func(o *Options) {
			_ = os.MkdirAll(o.DataDir, 0o700)
			_ = os.Chmod(o.DataDir, 0o755)
		}, "chmod 700"},
	} {
		t.Run(name, func(t *testing.T) {
			o := opts(t, System{Root: t.TempDir()})
			tt.edit(&o)
			if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}
}

type fakeRoot struct {
	encrypted []string // names passed to systemd-creds encrypt
	chowned   map[string][2]int
}

func (f *fakeRoot) system(t *testing.T, creds bool) System {
	f.chowned = map[string][2]int{}
	s := System{
		Root: t.TempDir(), IsRoot: true, SystemdRunning: true,
		LookupUser: func(name string) (int, int, error) {
			if name != "provenum" {
				return 0, 0, errors.New("unknown user")
			}
			return 998, 997, nil
		},
		Chown: func(p string, uid, gid int) error { f.chowned[p] = [2]int{uid, gid}; return nil },
	}
	if creds {
		s.SystemdCredsEncrypt = func(_ context.Context, key []byte, name, out string) error {
			f.encrypted = append(f.encrypted, name)
			return os.WriteFile(out, append([]byte("ENCRYPTED:"), byte(len(key))), 0o600)
		}
	}
	return s
}

func TestInitAsRootUsesEncryptedCredential(t *testing.T) {
	var f fakeRoot
	o := opts(t, f.system(t, true))
	o.ServiceUser = "provenum"
	res, err := Init(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.MasterKey != KeySystemdEncrypted || len(f.encrypted) != 1 || f.encrypted[0] != "master.key" {
		t.Fatalf("%+v %v", res, f.encrypted)
	}
	if _, err := os.Stat(filepath.Join(o.DataDir, "master.key")); !errors.Is(err, os.ErrNotExist) {
		t.Error("plain master key written next to the database although systemd-creds is available")
	}
	drop, err := os.ReadFile(filepath.Join(o.Sys.Root, DropInPath))
	if err != nil || !strings.Contains(string(drop), "\nLoadCredentialEncrypted=master.key:/etc/credstore.encrypted/provenum-master.key\n") {
		t.Fatalf("drop-in: %q %v", drop, err)
	}
	if m := mode(t, filepath.Dir(filepath.Join(o.Sys.Root, EncryptedCredPath))); m != 0o700 {
		t.Errorf("credstore.encrypted mode %v", m)
	}
	// The data directory belongs to the service user, credentials stay root's.
	for _, p := range []string{o.DataDir, filepath.Join(o.DataDir, "provenum.db")} {
		if f.chowned[p] != [2]int{998, 997} {
			t.Errorf("%s not chowned: %v", p, f.chowned)
		}
	}
	for p := range f.chowned {
		if !strings.HasPrefix(p, o.DataDir) {
			t.Errorf("chowned outside the data directory: %s", p)
		}
	}

	// A second init must not replace the credential.
	if _, err := Init(context.Background(), o); !errors.Is(err, ErrAlreadyInitialised) {
		t.Errorf("second init: %v", err)
	}
}

func TestInitAsRootWithoutSystemdCreds(t *testing.T) {
	var f fakeRoot
	o := opts(t, f.system(t, false))
	o.ServiceUser = "provenum"
	res, err := Init(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.MasterKey != KeySystemd {
		t.Fatalf("mode %s", res.MasterKey)
	}
	p := filepath.Join(o.Sys.Root, PlainCredPath)
	if m := mode(t, p); m != 0o600 {
		t.Errorf("credential mode %v", m)
	}
	if _, ok := f.chowned[p]; ok {
		t.Error("credential handed to the service user; systemd reads it as root")
	}
	drop, _ := os.ReadFile(filepath.Join(o.Sys.Root, DropInPath))
	if !strings.Contains(string(drop), "\nLoadCredential=master.key:/etc/credstore/provenum-master.key\n") {
		t.Errorf("drop-in: %q", drop)
	}
}

func TestInitAsRootNeedsServiceUser(t *testing.T) {
	var f fakeRoot
	o := opts(t, f.system(t, true))
	if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "--service-user") {
		t.Fatalf("got %v", err)
	}
	o.ServiceUser = "nobody-here"
	if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "unknown user") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(o.DataDir); !errors.Is(err, os.ErrNotExist) {
		t.Error("data directory created before the options were checked")
	}
}
