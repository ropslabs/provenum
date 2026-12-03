// Package secrets handles the server's master key and the secrets sealed
// with it (the SSH private key, later registry credentials).
//
// The master key is 32 random bytes. It is loaded, in this order, from
// the systemd credential "master.key" ($CREDENTIALS_DIRECTORY, provided by
// LoadCredentialEncrypted= or LoadCredential=), or from a key file outside the
// data directory (default /etc/provenum/master.key, root:provenum 0640). It is
// never stored in the database or next to it, so a backup of the data
// directory alone does not reveal the secrets.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// KeySize is the size of the master key in bytes (AES-256).
const KeySize = 32

// CredentialName is the systemd credential name of the master key.
const CredentialName = "master.key"

// DefaultKeyFile is the master key file used where systemd credentials are
// not available. It lives outside the data directory on purpose.
const DefaultKeyFile = "/etc/provenum/master.key"

// sealVersion prefixes sealed data, so the format can change later.
const sealVersion = 1

// GenerateKey returns a new random master key.
func GenerateKey() []byte {
	k := make([]byte, KeySize)
	_, _ = rand.Read(k) // crypto/rand.Read never returns an error
	return k
}

// Seal encrypts plaintext with AES-256-GCM. aad binds the ciphertext to its
// purpose (e.g. "ssh-key:default"), so a sealed value cannot be moved to
// another place and still open.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce) // a fresh random nonce per seal
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, sealVersion)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// Open decrypts data from Seal.
func Open(key, sealed, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < 1+gcm.NonceSize()+gcm.Overhead() || sealed[0] != sealVersion {
		return nil, errors.New("sealed data: unknown format")
	}
	nonce := sealed[1 : 1+gcm.NonceSize()]
	pt, err := gcm.Open(nil, nonce, sealed[1+gcm.NonceSize():], aad)
	if err != nil {
		return nil, errors.New("sealed data: wrong master key or data was modified")
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	return gcm, nil
}

// ErrNoMasterKey means neither a systemd credential nor a key file exists.
var ErrNoMasterKey = errors.New("no master key found")

// LoadMasterKey returns the master key and where it came from.
// credentialsDir is $CREDENTIALS_DIRECTORY ("" outside systemd); keyFile is
// the fallback key file.
func LoadMasterKey(keyFile, credentialsDir string) (key []byte, source string, err error) {
	if credentialsDir != "" {
		p := filepath.Join(credentialsDir, CredentialName)
		key, err := os.ReadFile(p)
		switch {
		case err == nil:
			if len(key) != KeySize {
				return nil, "", fmt.Errorf("systemd credential %s: %d bytes, want %d", CredentialName, len(key), KeySize)
			}
			return key, "systemd credential " + CredentialName, nil
		case !errors.Is(err, os.ErrNotExist):
			return nil, "", fmt.Errorf("systemd credential %s: %w", CredentialName, err)
		}
	}
	fi, err := os.Stat(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("%w: neither the systemd credential %q nor %s exists; run `provenum init` first", ErrNoMasterKey, CredentialName, keyFile)
	}
	if err != nil {
		return nil, "", fmt.Errorf("master key: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("master key %s is not a regular file", keyFile)
	}
	// 0640 lets the service read a root-owned key through its group without
	// being able to change it; group write and any access by others are refused.
	if fi.Mode().Perm()&0o037 != 0 {
		return nil, "", fmt.Errorf("master key %s has mode %04o; it must not be writable by group or accessible by others (chmod 640, owner root, group of the service user)", keyFile, fi.Mode().Perm())
	}
	key, err = os.ReadFile(keyFile)
	if err != nil {
		return nil, "", fmt.Errorf("master key: %w", err)
	}
	if len(key) != KeySize {
		return nil, "", fmt.Errorf("master key %s: %d bytes, want %d", keyFile, len(key), KeySize)
	}
	return key, keyFile, nil
}

// CheckKeyLocation refuses a key file inside the data directory: every backup
// of the data directory would then hold the database and the key that opens
// its secrets. Symbolic links are resolved where the paths exist.
func CheckKeyLocation(keyFile, dataDir string) error {
	if !filepath.IsAbs(keyFile) {
		return fmt.Errorf("master key file %q must be an absolute path", keyFile)
	}
	inside := WithinDir
	bad := inside(filepath.Clean(keyFile), filepath.Clean(dataDir))
	if !bad {
		kd, err1 := filepath.EvalSymlinks(filepath.Dir(keyFile))
		dd, err2 := filepath.EvalSymlinks(dataDir)
		bad = err1 == nil && err2 == nil && inside(filepath.Join(kd, filepath.Base(keyFile)), dd)
	}
	if bad {
		return fmt.Errorf("master key file %s is inside the data directory %s: keep it apart, so a backup of the data does not carry the key (default %s)", keyFile, dataDir, DefaultKeyFile)
	}
	return nil
}

// WithinDir reports whether path p lies inside dir (lexically, both cleaned).
func WithinDir(p, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(p))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// WriteKeyFile writes key to path with the given mode (0600, or 0640 when a
// root-owned key is readable by the service's group). It never overwrites an
// existing file: losing the old key would make every sealed secret unreadable.
func WriteKeyFile(path string, key []byte, perm os.FileMode) error {
	if perm&0o037 != 0 {
		return fmt.Errorf("master key mode %04o is too open", perm)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("write master key: %w", err)
	}
	// The umask may have removed bits; set exactly what was asked for.
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write master key: %w", err)
	}
	return nil
}
