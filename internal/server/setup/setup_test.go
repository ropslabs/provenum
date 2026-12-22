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
	base := t.TempDir()
	return Options{
		DataDir:         filepath.Join(base, "data"),
		KeyFile:         filepath.Join(base, "etc", "master.key"),
		CredentialsFile: filepath.Join(base, "init-credentials.txt"),
		TokenFile:       filepath.Join(base, "init-token.txt"),
		AdminName:       "admin",
		MasterKey:       KeyAuto,
		Argon2:          cheap,
		Now:             func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) },
		Sys:             sys,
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
	for _, f := range []string{o.KeyFile, filepath.Join(o.DataDir, "provenum.db"), o.CredentialsFile, o.TokenFile} {
		if m := mode(t, f); m != 0o600 {
			t.Errorf("%s mode %v", f, m)
		}
	}
	if res.MasterKeyLocation != o.KeyFile || res.CredentialsFile != o.CredentialsFile || res.TokenFile != o.TokenFile {
		t.Errorf("locations: %+v", res)
	}
	entries, _ := os.ReadDir(o.DataDir)
	for _, e := range entries {
		if e.Name() != "provenum.db" && !strings.HasPrefix(e.Name(), "provenum.db-") {
			t.Errorf("unexpected file in the data directory: %s", e.Name())
		}
	}
	creds, err := os.ReadFile(o.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"admin_user: admin\n", "admin_password: " + res.GeneratedPassword + "\n", "admin_token: " + res.Token + "\n"} {
		if !strings.Contains(string(creds), want) {
			t.Errorf("credentials file lacks %q:\n%s", want, creds)
		}
	}

	// The token file holds the token alone, so that login reads it without
	// any filtering.
	if tok, err := os.ReadFile(o.TokenFile); err != nil || string(tok) != res.Token+"\n" {
		t.Errorf("token file: want only the token and a newline, err %v", err)
	}

	// Everything init stored works together.
	ctx := context.Background()
	key, _, err := secrets.LoadMasterKey(o.KeyFile, "")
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
	before, _ := os.ReadFile(o.KeyFile)
	creds, _ := os.ReadFile(o.CredentialsFile)
	if _, err := Init(context.Background(), o); !errors.Is(err, ErrAlreadyInitialised) {
		t.Fatalf("second init: %v", err)
	}
	after, _ := os.ReadFile(o.KeyFile)
	if string(before) != string(after) {
		t.Fatal("second init replaced the master key")
	}
	if c, _ := os.ReadFile(o.CredentialsFile); string(c) != string(creds) {
		t.Fatal("second init touched the credentials file")
	}
}

func TestInitKeepsGivenPasswordOutOfFile(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	o.AdminPassword = "correct horse battery"
	res, err := Init(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	creds, _ := os.ReadFile(o.CredentialsFile)
	if res.GeneratedPassword != "" || strings.Contains(string(creds), o.AdminPassword) || strings.Contains(string(creds), "admin_password") {
		t.Errorf("chosen password written:\n%s", creds)
	}
	if !strings.Contains(string(creds), res.Token) {
		t.Errorf("token missing:\n%s", creds)
	}
}

func TestInitRemovesCredentialsOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	o := opts(t, System{Root: t.TempDir()})
	if err := os.MkdirAll(filepath.Dir(o.KeyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	// A key directory init cannot write to makes it fail after both files
	// were written.
	if err := os.Chmod(filepath.Dir(o.KeyFile), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(o.KeyFile), 0o700) })
	if _, err := Init(context.Background(), o); err == nil {
		t.Fatal("init succeeded without writing its key")
	}
	for _, f := range []string{o.CredentialsFile, o.TokenFile} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s of a failed init left behind", f)
		}
	}
}

func TestInitTokenFile(t *testing.T) {
	t.Run("existing file refused, nothing left behind", func(t *testing.T) {
		o := opts(t, System{Root: t.TempDir()})
		if err := os.WriteFile(o.TokenFile, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Init(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), o.TokenFile+" already exists; move it away or name another with --token-file") {
			t.Fatalf("err = %v, want the existing file named and what to do", err)
		}
		if b, _ := os.ReadFile(o.TokenFile); string(b) != "old\n" {
			t.Error("existing token file changed")
		}
		if _, err := os.Stat(o.CredentialsFile); !errors.Is(err, os.ErrNotExist) {
			t.Error("credentials file left behind")
		}
	})
	t.Run("same path as the credentials file", func(t *testing.T) {
		o := opts(t, System{Root: t.TempDir()})
		o.TokenFile = o.CredentialsFile
		if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "token file") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("inside the data directory", func(t *testing.T) {
		o := opts(t, System{Root: t.TempDir()})
		o.TokenFile = filepath.Join(o.DataDir, "token.txt")
		if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "token file") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("none asked for", func(t *testing.T) {
		o := opts(t, System{Root: t.TempDir()})
		o.TokenFile = ""
		res, err := Init(context.Background(), o)
		if err != nil || res.TokenFile != "" {
			t.Fatalf("res.TokenFile %q, err %v", res.TokenFile, err)
		}
	})
}

func TestInitReportsLeftoverKey(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	if err := os.MkdirAll(filepath.Dir(o.KeyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := secrets.WriteKeyFile(o.KeyFile, secrets.GenerateKey(), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(o.KeyFile)
	if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "failed init") ||
		!strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("leftover key: %v", err)
	}
	// Refused before anything was written; the key is kept as it was.
	if after, _ := os.ReadFile(o.KeyFile); string(after) != string(before) {
		t.Error("init replaced an existing master key")
	}
	for _, p := range []string{o.CredentialsFile, o.TokenFile, filepath.Join(o.DataDir, DatabaseName)} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s written although init refused", p)
		}
	}
}

// A database whose master key is gone: init changes nothing and says the
// key is missing (docs/docker.md: one volume restored without the other).
func TestInitDatabaseWithoutKey(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	if _, err := Init(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(o.KeyFile); err != nil {
		t.Fatal(err)
	}
	o.CredentialsFile, o.TokenFile = "", ""
	_, err := Init(context.Background(), o)
	if !errors.Is(err, ErrAlreadyInitialised) || !strings.Contains(err.Error(), "master key "+o.KeyFile+" is missing") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(o.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Error("init created a new master key for an initialised database")
	}
}

// Without a credentials file, init writes no secret anywhere: the caller
// shows them on a terminal.
func TestInitWithoutFiles(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	o.CredentialsFile, o.TokenFile = "", ""
	res, err := Init(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.GeneratedPassword == "" || res.Token == "" || res.CredentialsFile != "" || res.TokenFile != "" {
		t.Fatalf("%+v", res)
	}
	entries, err := os.ReadDir(filepath.Dir(o.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "data,etc" {
		t.Errorf("init wrote %v; want only the data directory and the key's directory", names)
	}
}

func TestInitRejects(t *testing.T) {
	for name, tt := range map[string]struct {
		edit func(*Options)
		want string
	}{
		"admin name":              {func(o *Options) { o.AdminName = "Admin User" }, "admin name"},
		"short password":          {func(o *Options) { o.AdminPassword = "short" }, "at least 12"},
		"relative data dir":       {func(o *Options) { o.DataDir = "data" }, "absolute path"},
		"unknown key mode":        {func(o *Options) { o.MasterKey = "tpm" }, "--master-key"},
		"systemd as user":         {func(o *Options) { o.MasterKey = KeySystemd }, "needs root"},
		"service user":            {func(o *Options) { o.ServiceUser = "provenum" }, "needs root"},
		"key in data dir":         {func(o *Options) { o.KeyFile = filepath.Join(o.DataDir, "master.key") }, "inside the data directory"},
		"credentials in data dir": {func(o *Options) { o.CredentialsFile = filepath.Join(o.DataDir, "c.txt") }, "outside the data directory"},
		"existing credentials":    {func(o *Options) { _ = os.WriteFile(o.CredentialsFile, []byte("old"), 0o600) }, "already exists"},
		"open data dir with contents": {func(o *Options) {
			_ = os.MkdirAll(o.DataDir, 0o700)
			_ = os.WriteFile(filepath.Join(o.DataDir, "old"), nil, 0o600)
			_ = os.Chmod(o.DataDir, 0o755)
		}, "chmod 700"},
		"open key dir with contents": {func(o *Options) {
			_ = os.MkdirAll(filepath.Dir(o.KeyFile), 0o700)
			_ = os.WriteFile(filepath.Join(filepath.Dir(o.KeyFile), "old"), nil, 0o600)
			_ = os.Chmod(filepath.Dir(o.KeyFile), 0o755)
		}, "not empty"},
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
	if _, err := os.Stat(o.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Error("plain master key written although systemd-creds is available")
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
		if !secrets.WithinDir(p, o.DataDir) {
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

func TestInitAsRootFileMode(t *testing.T) {
	var f fakeRoot
	o := opts(t, f.system(t, false))
	o.ServiceUser = "provenum"
	o.MasterKey = KeyFile
	res, err := Init(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.MasterKey != KeyFile || res.MasterKeyLocation != o.KeyFile || res.DropIn != "" {
		t.Fatalf("%+v", res)
	}
	// root:provenum 0640: the server reads it through its group, cannot change it.
	if m := mode(t, o.KeyFile); m != 0o640 {
		t.Errorf("key mode %v", m)
	}
	if f.chowned[o.KeyFile] != [2]int{0, 997} {
		t.Errorf("key owner %v", f.chowned[o.KeyFile])
	}
	if _, ok := f.chowned[o.CredentialsFile]; ok {
		t.Error("credentials file handed to the service user")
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

// Mount points Docker (or another tool) created with mode 0755: empty,
// so init closes them to 0700 and goes on.
func TestInitTightensEmptyOpenDirs(t *testing.T) {
	o := opts(t, System{Root: t.TempDir()})
	for _, d := range []string{o.DataDir, filepath.Dir(o.KeyFile)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Init(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{o.DataDir, filepath.Dir(o.KeyFile)} {
		if m := mode(t, d); m != 0o700 {
			t.Errorf("%s mode %v, want 0700", d, m)
		}
	}
	entries, _ := os.ReadDir(o.DataDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".init-") {
			t.Errorf("write probe %s left behind", e.Name())
		}
	}
}

// A data directory init cannot write to fails with the reason.
func TestInitDataDirNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	o := opts(t, System{Root: t.TempDir()})
	if err := os.MkdirAll(o.DataDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(o.DataDir, 0o700) })
	if _, err := Init(context.Background(), o); err == nil || !strings.Contains(err.Error(), "not writable by this user") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(o.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Error("master key written although the data directory is not writable")
	}
}
