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
	data, creds := t.TempDir(), t.TempDir()
	if _, _, err := LoadMasterKey(data, ""); !errors.Is(err, ErrNoMasterKey) {
		t.Fatalf("no key: %v", err)
	}

	key := GenerateKey()
	if err := WriteKeyFile(filepath.Join(data, KeyFileName), key); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(filepath.Join(data, KeyFileName), GenerateKey()); err == nil {
		t.Fatal("existing key file overwritten")
	}
	got, src, err := LoadMasterKey(data, creds) // empty credentials dir: falls back to the file
	if err != nil || !bytes.Equal(got, key) || !strings.HasSuffix(src, KeyFileName) {
		t.Fatalf("file key: %v %q", err, src)
	}

	if err := os.Chmod(filepath.Join(data, KeyFileName), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadMasterKey(data, ""); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("group-readable key accepted: %v", err)
	}

	credKey := GenerateKey()
	if err := os.WriteFile(filepath.Join(creds, CredentialName), credKey, 0o400); err != nil {
		t.Fatal(err)
	}
	got, src, err = LoadMasterKey(data, creds) // the systemd credential wins
	if err != nil || !bytes.Equal(got, credKey) || !strings.Contains(src, "systemd credential") {
		t.Fatalf("credential: %v %q", err, src)
	}

	if err := os.WriteFile(filepath.Join(creds, CredentialName), []byte("short"), 0o400); err == nil {
		if _, _, err := LoadMasterKey(data, creds); err == nil {
			t.Error("short credential accepted")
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
