package secrets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSealOpen(t *testing.T) {
	key := GenerateKey()
	sealed, err := Seal(key, []byte("secret"), []byte("ssh-key:default"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret")) {
		t.Fatal("plaintext visible")
	}
	pt, err := Open(key, sealed, []byte("ssh-key:default"))
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := Open(key, sealed, []byte("ssh-key:other")); err == nil {
		t.Error("opened with another purpose (aad)")
	}
	if _, err := Open(GenerateKey(), sealed, []byte("ssh-key:default")); err == nil {
		t.Error("opened with another key")
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(key, tampered, []byte("ssh-key:default")); err == nil {
		t.Error("opened modified data")
	}
	if _, err := Open(key, sealed[:5], nil); err == nil {
		t.Error("opened truncated data")
	}
	if _, err := Seal(key[:16], []byte("x"), nil); err == nil {
		t.Error("short key accepted")
	}
	s2, _ := Seal(key, []byte("secret"), []byte("ssh-key:default"))
	if bytes.Equal(sealed, s2) {
		t.Error("nonce reused")
	}
}

func TestLoadMasterKey(t *testing.T) {
	dir, creds := t.TempDir(), t.TempDir()
	file := filepath.Join(dir, "master.key")
	if _, _, err := LoadMasterKey(file, ""); !errors.Is(err, ErrNoMasterKey) {
		t.Fatalf("no key: %v", err)
	}

	key := GenerateKey()
	if err := WriteKeyFile(file, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(file, GenerateKey(), 0o600); err == nil {
		t.Fatal("existing key file overwritten")
	}
	got, src, err := LoadMasterKey(file, creds) // empty credentials dir: falls back to the file
	if err != nil || !bytes.Equal(got, key) || src != file {
		t.Fatalf("file key: %v %q", err, src)
	}

	for perm, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: true, 0o440: true, 0o660: false, 0o644: false, 0o604: false, 0o650: false} {
		if err := os.Chmod(file, perm); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadMasterKey(file, ""); (err == nil) != ok {
			t.Errorf("mode %04o: %v", perm, err)
		}
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(filepath.Join(dir, "other.key"), key, 0o644); err == nil {
		t.Error("key written world-readable")
	}

	credKey := GenerateKey()
	if err := os.WriteFile(filepath.Join(creds, CredentialName), credKey, 0o400); err != nil {
		t.Fatal(err)
	}
	got, src, err = LoadMasterKey(file, creds) // the systemd credential wins
	if err != nil || !bytes.Equal(got, credKey) || !strings.Contains(src, "systemd credential") {
		t.Fatalf("credential: %v %q", err, src)
	}

	if err := os.WriteFile(filepath.Join(creds, CredentialName), []byte("short"), 0o400); err == nil {
		if _, _, err := LoadMasterKey(file, creds); err == nil {
			t.Error("short credential accepted")
		}
	}
}

func TestCheckKeyLocation(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(data, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(data, "sub"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for p, ok := range map[string]bool{
		"/etc/provenum/master.key":                  true,
		filepath.Join(root, "master.key"):           true,
		filepath.Join(root, "data-keys/master.key"): true, // a sibling with a common name prefix
		filepath.Join(data, "master.key"):           false,
		filepath.Join(data, "sub/master.key"):       false,
		filepath.Join(data, "../data/master.key"):   false,
		filepath.Join(root, "link/master.key"):      false, // a symlink into the data directory
		"master.key":                                false, // relative
	} {
		if err := CheckKeyLocation(p, data); (err == nil) != ok {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestSSHKey(t *testing.T) {
	master := GenerateKey()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	k, err := NewSSHKey(master, "k1", "default", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(k.PublicKey, "ssh-ed25519 AAAA") || !strings.HasSuffix(k.PublicKey, " provenum") {
		t.Fatalf("public key %q", k.PublicKey)
	}
	signer, err := SSHSigner(master, k)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil || !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatalf("signer does not match the public key: %v", err)
	}
	if _, err := SSHSigner(GenerateKey(), k); err == nil {
		t.Error("opened with another master key")
	}
	k.Name = "other" // a sealed key moved to another name does not open
	if _, err := SSHSigner(master, k); err == nil {
		t.Error("opened under another name")
	}

	line := AuthorizedKeysLine(k)
	if !strings.HasPrefix(line, `restrict,command="sudo /usr/bin/provenum-collect" ssh-ed25519 `) {
		t.Errorf("authorized_keys line %q", line)
	}
	if _, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil || len(opts) != 2 {
		t.Errorf("line does not parse as authorized_keys: %v %v", opts, err)
	}
}
