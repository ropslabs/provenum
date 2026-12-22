// Package setup implements `provenum init`: data directory, master key,
// admin user, bootstrap token and the server's SSH key.
package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/store"
)

// MasterKeyMode says where init stores the master key.
type MasterKeyMode string

// Master key modes, best first. "auto" picks the best one available.
const (
	KeyAuto             MasterKeyMode = "auto"
	KeySystemdEncrypted MasterKeyMode = "systemd-encrypted" // LoadCredentialEncrypted= (systemd ≥ 250)
	KeySystemd          MasterKeyMode = "systemd"           // LoadCredential=, root-only file
	KeyFile             MasterKeyMode = "file"              // Options.KeyFile, outside the data directory
)

// Paths of the systemd credential files and the unit drop-in, relative to
// System.Root (normally "/").
const (
	EncryptedCredPath = "etc/credstore.encrypted/provenum-master.key" //nolint:gosec // G101: a path, not a credential
	PlainCredPath     = "etc/credstore/provenum-master.key"           //nolint:gosec // G101: a path, not a credential
	DropInPath        = "etc/systemd/system/provenum.service.d/master-key.conf"
)

// System is the part of the host init touches, injectable for tests.
type System struct {
	Root           string // prefix for /etc paths; "/" in production
	IsRoot         bool
	SystemdRunning bool
	// SystemdCredsEncrypt runs `systemd-creds encrypt` with the key on
	// stdin; nil when systemd-creds is not available.
	SystemdCredsEncrypt func(ctx context.Context, key []byte, name, out string) error
	LookupUser          func(name string) (uid, gid int, err error)
	Chown               func(path string, uid, gid int) error
}

// HostSystem describes the running host.
func HostSystem() System {
	s := System{
		Root:       "/",
		IsRoot:     os.Geteuid() == 0,
		LookupUser: lookupUser,
		Chown:      os.Chown,
	}
	if fi, err := os.Stat("/run/systemd/system"); err == nil && fi.IsDir() {
		s.SystemdRunning = true
	}
	if path, err := exec.LookPath("systemd-creds"); err == nil {
		s.SystemdCredsEncrypt = func(ctx context.Context, key []byte, name, out string) error {
			cmd := exec.CommandContext(ctx, path, "encrypt", "--name="+name, "-", out) //nolint:gosec // G204: fixed binary and arguments
			cmd.Stdin = bytes.NewReader(key)
			if b, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("systemd-creds encrypt: %w: %s", err, bytes.TrimSpace(b))
			}
			return nil
		}
	}
	return s
}

func lookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("user %q: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("user %q: %w", name, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("user %q: %w", name, err)
	}
	return uid, gid, nil
}

// Options configure Init.
type Options struct {
	DataDir       string
	AdminName     string
	AdminPassword string // empty: generate one
	MasterKey     MasterKeyMode
	// KeyFile is where the "file" mode stores the master key (normally
	// /etc/provenum/master.key); never inside DataDir.
	KeyFile string
	// CredentialsFile receives the admin password (if generated) and the
	// bootstrap token, mode 0600. It must not exist yet and must not be
	// inside DataDir, which is handed to the service user. Empty: no file;
	// the caller shows the secrets on a terminal (init --terminal-only).
	CredentialsFile string
	// TokenFile, if set, receives the bootstrap token alone (one line, mode
	// 0600), so that `provenum login < FILE` needs no filtering of the
	// credentials file. Same rules as CredentialsFile.
	TokenFile string
	// ServiceUser owns the data directory when init runs as root, so that
	// the server can run unprivileged. Empty when not running as root.
	ServiceUser string
	Argon2      auth.Argon2Params
	Now         func() time.Time
	Sys         System
}

// Result is what init created. Secrets in it are shown once and never
// stored in clear.
type Result struct {
	AdminName         string
	GeneratedPassword string // empty if the password was given
	Token             string
	TokenScopes       []string
	AuthorizedKeys    string // line for the hosts' authorized_keys (SSH installed mode)
	MasterKey         MasterKeyMode
	MasterKeyLocation string
	DropIn            string // unit drop-in written, if any ("" for file mode)
	CredentialsFile   string // holds the password (if generated) and the token
	TokenFile         string // holds only the token; empty if none was asked for
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// ErrAlreadyInitialised means the database already has users.
var ErrAlreadyInitialised = errors.New("provenum is already initialised in this data directory")

// Init sets up a new installation. It refuses to touch an initialised one.
func Init(ctx context.Context, o Options) (Result, error) {
	if !validName.MatchString(o.AdminName) {
		return Result{}, fmt.Errorf("admin name %q: use lower-case letters, digits, '.', '_' or '-', starting with a letter", o.AdminName)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	password, generated := o.AdminPassword, false
	if password == "" {
		password, generated = auth.GeneratePassword(), true
	}
	hash, err := auth.HashPassword(password, o.Argon2)
	if err != nil {
		return Result{}, err
	}
	uid, gid, err := o.owner()
	if err != nil {
		return Result{}, err
	}
	mode, err := o.resolveMode()
	if err != nil {
		return Result{}, err
	}
	if mode == KeyFile {
		if err := secrets.CheckKeyLocation(o.KeyFile, o.DataDir); err != nil {
			return Result{}, err
		}
	}
	if o.CredentialsFile != "" && (!filepath.IsAbs(o.CredentialsFile) || secrets.WithinDir(o.CredentialsFile, o.DataDir)) {
		return Result{}, fmt.Errorf("credentials file %q: want an absolute path outside the data directory", o.CredentialsFile)
	}
	if o.TokenFile != "" && (!filepath.IsAbs(o.TokenFile) || secrets.WithinDir(o.TokenFile, o.DataDir) || o.TokenFile == o.CredentialsFile) {
		return Result{}, fmt.Errorf("token file %q: want an absolute path outside the data directory, other than the credentials file", o.TokenFile)
	}
	// A key without an initialised database: refused before anything is
	// written (not even an empty database), and never overwritten
	// (storeMasterKey refuses too).
	dbPath := filepath.Join(o.DataDir, DatabaseName)
	if mode == KeyFile {
		present, _, err := masterKeyPresent(o.KeyFile, "")
		if err != nil {
			return Result{}, err
		}
		initialised, err := databaseInitialised(ctx, dbPath)
		if err != nil {
			return Result{}, err
		}
		if present && !initialised {
			return Result{}, fmt.Errorf("the master key %s already exists, but the database in %s is not initialised; nothing was changed. "+
				"If the key belongs to a data directory you still have, restore that instead. "+
				"Only if it is left over from a failed init, remove it yourself and run init again", o.KeyFile, o.DataDir)
		}
	}
	if err := prepareDataDir(o.DataDir); err != nil {
		return Result{}, err
	}

	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = st.Close() }()
	if ok, err := st.Initialised(ctx); err != nil {
		return Result{}, err
	} else if ok {
		if mode == KeyFile {
			if present, _, err := masterKeyPresent(o.KeyFile, ""); err == nil && !present {
				return Result{}, fmt.Errorf("%w (%s); nothing was changed. Its master key %s is missing: "+
					"restore it from its backup (docs/server.md, Backup); a new key could not open the stored secrets",
					ErrAlreadyInitialised, o.DataDir, o.KeyFile)
			}
		}
		return Result{}, fmt.Errorf("%w (%s); nothing was changed", ErrAlreadyInitialised, o.DataDir)
	}

	now := o.Now().UTC().Truncate(time.Second)
	masterKey := secrets.GenerateKey()
	sshKey, err := secrets.NewSSHKey(masterKey, auth.NewID(), "default", now)
	if err != nil {
		return Result{}, err
	}
	adminID := auth.NewID()
	tok, secret, err := auth.NewToken(auth.NewTokenRequest{
		Name: "bootstrap", Kind: store.TokenUser, UserID: adminID,
		Scopes: []auth.Scope{auth.ScopeRead, auth.ScopePlan, auth.ScopeAdmin},
	}, now)
	if err != nil {
		return Result{}, err
	}

	res := Result{AdminName: o.AdminName, Token: secret, TokenScopes: tok.Scopes, MasterKey: mode,
		AuthorizedKeys: secrets.AuthorizedKeysLine(sshKey), CredentialsFile: o.CredentialsFile, TokenFile: o.TokenFile}
	if generated {
		res.GeneratedPassword = password
	}
	// The credentials file is written first, so that the secrets cannot be
	// lost once the database holds their hashes; it is removed again if
	// init fails later. Without one (CredentialsFile empty) the caller
	// shows the secrets on a terminal.
	ok := false
	if o.CredentialsFile != "" {
		if err := writeCredentials(o.CredentialsFile, res, now); err != nil {
			return Result{}, err
		}
		defer func() {
			if !ok {
				_ = os.Remove(o.CredentialsFile)
			}
		}()
	}
	if o.TokenFile != "" {
		if err := writeSecretFile(o.TokenFile, "token file", "--token-file", secret+"\n"); err != nil {
			return Result{}, err
		}
		defer func() {
			if !ok {
				_ = os.Remove(o.TokenFile)
			}
		}()
	}
	// The key is stored before the database is written: a failure in
	// between leaves a key without users, which the next init reports,
	// instead of users whose secrets no key can open.
	if res.MasterKeyLocation, res.DropIn, err = o.storeMasterKey(ctx, mode, masterKey, uid, gid); err != nil {
		return Result{}, err
	}

	detail, _ := json.Marshal(map[string]any{"master_key": mode})
	err = st.Bootstrap(ctx, store.Bootstrap{
		Admin:  store.User{ID: adminID, Name: o.AdminName, PasswordHash: hash, IsAdmin: true, CreatedAt: now},
		Token:  tok,
		SSHKey: sshKey,
		Audit: []store.AuditEntry{
			{At: now, Actor: "system", Action: "init", Target: "user:" + o.AdminName, Detail: string(detail)},
			{At: now, Actor: "system", Action: "token.create", Target: "token:" + tok.ID, Detail: `{"name":"bootstrap"}`},
			{At: now, Actor: "system", Action: "sshkey.create", Target: "sshkey:default"},
		},
	})
	if errors.Is(err, store.ErrAlreadyInitialised) {
		return Result{}, fmt.Errorf("%w (%s)", ErrAlreadyInitialised, o.DataDir)
	}
	if err != nil {
		return Result{}, err
	}
	if err := st.Close(); err != nil {
		return Result{}, fmt.Errorf("close database: %w", err)
	}
	if uid >= 0 {
		if err := chownTree(o.Sys.Chown, o.DataDir, uid, gid); err != nil {
			return Result{}, err
		}
	}
	ok = true
	return res, nil
}

// writeCredentials writes the secrets init shows once into a new file with
// mode 0600. A password the admin chose is not written.
func writeCredentials(path string, r Result, now time.Time) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Provenum initial credentials, written by `provenum init` at %s.\n", now.Format(time.RFC3339))
	fmt.Fprintf(&b, "# Move them into a password manager, then delete this file.\n")
	fmt.Fprintf(&b, "admin_user: %s\n", r.AdminName)
	if r.GeneratedPassword != "" {
		fmt.Fprintf(&b, "admin_password: %s\n", r.GeneratedPassword)
	}
	fmt.Fprintf(&b, "admin_token: %s\n", r.Token)
	fmt.Fprintf(&b, "admin_token_scopes: %s\n", strings.Join(r.TokenScopes, ","))
	return writeSecretFile(path, "credentials file", "--credentials-file", b.String())
}

// writeSecretFile writes content into a new file with mode 0600; it refuses
// an existing file and removes a partly written one.
func writeSecretFile(path, what, flag, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s %s already exists; move it away or name another with %s", what, path, flag)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("%s: %w", what, err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// owner returns the uid/gid that should own the data directory, or -1 to
// leave ownership as it is.
func (o Options) owner() (int, int, error) {
	if !o.Sys.IsRoot {
		if o.ServiceUser != "" {
			return 0, 0, errors.New("--service-user needs root; without root the data directory belongs to the current user")
		}
		return -1, -1, nil
	}
	if o.ServiceUser == "" {
		return 0, 0, errors.New("running as root: name the user the server runs as with --service-user (normally provenum; root is possible but not recommended)")
	}
	uid, gid, err := o.Sys.LookupUser(o.ServiceUser)
	if err != nil {
		return 0, 0, fmt.Errorf("service user: %w", err)
	}
	return uid, gid, nil
}

func (o Options) resolveMode() (MasterKeyMode, error) {
	s := o.Sys
	switch o.MasterKey {
	case KeyAuto, "":
		switch {
		case s.IsRoot && s.SystemdRunning && s.SystemdCredsEncrypt != nil:
			return KeySystemdEncrypted, nil
		case s.IsRoot && s.SystemdRunning:
			return KeySystemd, nil
		default:
			return KeyFile, nil
		}
	case KeySystemdEncrypted:
		if !s.IsRoot || s.SystemdCredsEncrypt == nil {
			return "", errors.New("--master-key systemd-encrypted needs root and systemd-creds (systemd 250 or later)")
		}
	case KeySystemd:
		if !s.IsRoot {
			return "", errors.New("--master-key systemd needs root")
		}
	case KeyFile:
	default:
		return "", fmt.Errorf("--master-key %q: want auto, systemd-encrypted, systemd or file", o.MasterKey)
	}
	return o.MasterKey, nil
}

func prepareDataDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("data directory %q must be an absolute path", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if err := tightenEmptyDir(dir, "data directory"); err != nil {
		return err
	}
	// A directory init cannot write to (a volume or bind mount owned by
	// another user) fails here with the reason, not later in SQLite.
	f, err := os.CreateTemp(dir, ".init-*")
	if err != nil {
		return fmt.Errorf("data directory %s is not writable by this user (with Docker: the volume must belong to user 65532, docs/docker.md): %w", dir, err)
	}
	_ = f.Close()
	if err := os.Remove(f.Name()); err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	return nil
}

// tightenEmptyDir makes sure dir is not accessible by group or others. An
// empty directory that is (Docker and other tools create mount points with
// mode 0755) is changed to 0700: it holds nothing anyone could have read or
// placed. A directory that already holds something is refused as before,
// since its contents may have been open to others.
func tightenEmptyDir(dir, what string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	perm := fi.Mode().Perm()
	if perm&0o077 == 0 {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s %s has mode %04o and is not empty; it must not be accessible by group or others (chmod 700)", what, dir, perm)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory, which needs x to be used; 0700 is the owner only
		return fmt.Errorf("%s %s has mode %04o and cannot be changed to 0700 (owned by another user? with Docker: the volume must belong to user 65532, docs/docker.md): %w", what, dir, perm, err)
	}
	return nil
}

func (o Options) storeMasterKey(ctx context.Context, mode MasterKeyMode, key []byte, uid, gid int) (location, dropIn string, err error) {
	sys := o.Sys
	switch mode {
	case KeyFile:
		// As root the key is root:<service group> 0640: the server reads it
		// through its group but cannot change it. Otherwise it is the
		// current user's, 0600.
		p := o.KeyFile
		perm, dirPerm := os.FileMode(0o600), os.FileMode(0o700)
		if uid >= 0 {
			perm, dirPerm = 0o640, 0o755
		}
		if err := os.MkdirAll(filepath.Dir(p), dirPerm); err != nil {
			return "", "", fmt.Errorf("create %s: %w (choose another place with --master-key-file)", filepath.Dir(p), err)
		}
		// The current user's key directory (a Docker volume's mount
		// point, for example) is closed like the data directory.
		if uid < 0 {
			if err := tightenEmptyDir(filepath.Dir(p), "master key directory"); err != nil {
				return "", "", err
			}
		}
		if err := secrets.WriteKeyFile(p, key, perm); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return "", "", fmt.Errorf("%s already exists but the database is not initialised: remove it if it is left over from a failed init", p)
			}
			return "", "", err
		}
		if uid >= 0 {
			if err := sys.Chown(p, 0, gid); err != nil {
				return "", "", fmt.Errorf("chown master key: %w", err)
			}
		}
		return p, "", nil
	case KeySystemd:
		p := filepath.Join(sys.Root, PlainCredPath)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", "", fmt.Errorf("create %s: %w", filepath.Dir(p), err)
		}
		if err := secrets.WriteKeyFile(p, key, 0o600); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return "", "", fmt.Errorf("%s already exists: remove it if it is left over from a failed init", p)
			}
			return "", "", err
		}
		d, err := writeDropIn(sys.Root, "LoadCredential="+secrets.CredentialName+":/"+PlainCredPath)
		return p, d, err
	case KeySystemdEncrypted:
		p := filepath.Join(sys.Root, EncryptedCredPath)
		if _, err := os.Stat(p); err == nil {
			return "", "", fmt.Errorf("%s already exists: remove it if it is left over from a failed init", p)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", "", fmt.Errorf("create %s: %w", filepath.Dir(p), err)
		}
		if err := sys.SystemdCredsEncrypt(ctx, key, secrets.CredentialName, p); err != nil {
			return "", "", err
		}
		d, err := writeDropIn(sys.Root, "LoadCredentialEncrypted="+secrets.CredentialName+":/"+EncryptedCredPath)
		return p, d, err
	}
	return "", "", fmt.Errorf("unknown master key mode %q", mode)
}

func writeDropIn(root, line string) (string, error) {
	p := filepath.Join(root, DropInPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: systemd unit directories are world-readable by convention
		return "", fmt.Errorf("create %s: %w", filepath.Dir(p), err)
	}
	body := "# Written by `provenum init`: the server's master key.\n[Service]\n" + line + "\n"
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // G302: a unit drop-in holds no secret
	if err != nil {
		return "", fmt.Errorf("write unit drop-in: %w", err)
	}
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write unit drop-in: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write unit drop-in: %w", err)
	}
	return p, nil
}

func chownTree(chown func(string, int, int) error, dir string, uid, gid int) error {
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return chown(p, uid, gid)
	})
	if err != nil {
		return fmt.Errorf("chown data directory: %w", err)
	}
	return nil
}
