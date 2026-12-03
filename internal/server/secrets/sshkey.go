package secrets

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/store"
)

// ForcedCommand is the authorized_keys option prefix for the server's key in
// SSH installed mode: no PTY, no forwarding of any kind, and exactly one
// command, whatever the client asks for. sudoers allows that binary only
// without arguments.
const ForcedCommand = `restrict,command="sudo /usr/bin/provenum-collect"`

func sshKeyAAD(name string) []byte { return []byte("provenum/ssh-key/v1/" + name) }

// NewSSHKey generates an Ed25519 key pair named name. The private key is
// sealed with the master key; the public key is in authorized_keys format
// with the comment "provenum".
func NewSSHKey(masterKey []byte, id, name string, now time.Time) (store.SSHKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return store.SSHKey{}, fmt.Errorf("generate SSH key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return store.SSHKey{}, fmt.Errorf("encode SSH key: %w", err)
	}
	sealed, err := Seal(masterKey, der, sshKeyAAD(name))
	if err != nil {
		return store.SSHKey{}, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return store.SSHKey{}, fmt.Errorf("encode SSH public key: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " provenum"
	return store.SSHKey{ID: id, Name: name, PublicKey: line, PrivateEnc: sealed, CreatedAt: now.UTC().Truncate(time.Second)}, nil
}

// SSHSigner opens the sealed private key of k.
func SSHSigner(masterKey []byte, k store.SSHKey) (ssh.Signer, error) {
	der, err := Open(masterKey, k.PrivateEnc, sshKeyAAD(k.Name))
	if err != nil {
		return nil, fmt.Errorf("SSH key %q: %w", k.Name, err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("SSH key %q: %w", k.Name, err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("SSH key %q: %w", k.Name, err)
	}
	return signer, nil
}

// AuthorizedKeysLine returns the line for a target's authorized_keys in SSH
// installed mode.
func AuthorizedKeysLine(k store.SSHKey) string {
	return ForcedCommand + " " + k.PublicKey
}
