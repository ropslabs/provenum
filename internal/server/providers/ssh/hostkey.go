// Package ssh is the SSH pull provider: it fetches and verifies host keys and
// runs provenum-collect on hosts over SSH (ARCHITECTURE §4.1).
//
// Host keys are never trusted on first use. A key scan only reports what a
// host offers; a key is trusted after an operator confirmed its fingerprint
// (explicitly, from a known_hosts file, or interactively), and every later
// connection accepts exactly that key and asks only for its type.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// keyFamilies are the host key types a key scan asks for, best first. A host
// that offers several is asked once per family, so that a fingerprint the
// operator checked on the host matches whichever type it belongs to.
var keyFamilies = [][]string{
	{gossh.KeyAlgoED25519},
	{gossh.KeyAlgoECDSA256, gossh.KeyAlgoECDSA384, gossh.KeyAlgoECDSA521},
	{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256},
}

// HostKeyAlgorithms returns the algorithms to request so that a host presents
// exactly the key type of key.
func HostKeyAlgorithms(key gossh.PublicKey) []string {
	if key.Type() == gossh.KeyAlgoRSA {
		return []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256}
	}
	return []string{key.Type()}
}

// Fingerprint returns the SHA256 fingerprint as ssh-keygen -l prints it.
func Fingerprint(key gossh.PublicKey) string { return gossh.FingerprintSHA256(key) }

// ParseKey parses a key in authorized_keys format ("ssh-ed25519 AAAA…").
func ParseKey(s string) (gossh.PublicKey, error) {
	key, _, _, _, err := gossh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	return key, nil
}

// FormatKey returns key in authorized_keys format without a comment.
func FormatKey(key gossh.PublicKey) string {
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
}

// errSeen stops a handshake once the host key has been seen.
var errSeen = errors.New("host key seen")

// Scanner fetches host keys.
type Scanner struct {
	Timeout time.Duration // per connection; default 10s
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Scan returns the host keys address:port offers, best type first. user is
// the login name sent in the handshake; authentication never starts. It fails
// only if the host cannot be reached or offers no key at all.
func (s Scanner) Scan(ctx context.Context, user, address string, port int) ([]gossh.PublicKey, error) {
	var keys []gossh.PublicKey
	var lastErr error
	for i, algos := range keyFamilies {
		key, err := s.offered(ctx, user, address, port, algos)
		switch {
		case key != nil:
			keys = append(keys, key)
		case errors.Is(err, errUnreachable):
			if i == 0 || len(keys) == 0 {
				return nil, err
			}
			lastErr = err
		default:
			lastErr = err // the host does not offer this type
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s offers no usable host key: %w", net.JoinHostPort(address, strconv.Itoa(port)), lastErr)
	}
	return keys, nil
}

var errUnreachable = errors.New("cannot reach the host")

func (s Scanner) offered(ctx context.Context, user, address string, port int, algos []string) (gossh.PublicKey, error) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	conn, err := s.dial(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreachable, err) //nolint:errorlint // one wrapped sentinel; the cause is text
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var seen gossh.PublicKey
	cfg := &gossh.ClientConfig{
		User:              user,
		HostKeyAlgorithms: algos,
		HostKeyCallback: func(_ string, _ net.Addr, key gossh.PublicKey) error {
			seen = key
			return errSeen
		},
	}
	_, _, _, err = gossh.NewClientConn(conn, addr, cfg)
	if seen != nil {
		return seen, nil
	}
	var ne net.Error
	if errors.As(err, &ne) || ctx.Err() != nil {
		return nil, fmt.Errorf("%w: SSH handshake with %s: %v", errUnreachable, addr, err) //nolint:errorlint // see above
	}
	return nil, fmt.Errorf("SSH handshake with %s: %w", addr, err)
}

func (s Scanner) dial(ctx context.Context, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, "tcp", addr)
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}
	return c, nil
}

// IsUnreachable reports whether a Scan error means the host could not be
// reached (as opposed to offering no usable key).
func IsUnreachable(err error) bool { return errors.Is(err, errUnreachable) }

// ErrHostKeyMismatch means the host presented another key than the
// confirmed one. The host must not be contacted again until an operator
// confirms the new key.
var ErrHostKeyMismatch = errors.New("host key mismatch")

// PinnedHostKey accepts exactly the confirmed key. On a mismatch it records
// the presented key in *presented.
func PinnedHostKey(confirmed gossh.PublicKey, presented *gossh.PublicKey) gossh.HostKeyCallback {
	want := confirmed.Marshal()
	return func(_ string, _ net.Addr, key gossh.PublicKey) error {
		if bytes.Equal(key.Marshal(), want) {
			return nil
		}
		if presented != nil {
			*presented = key
		}
		return fmt.Errorf("%w: the host presented %s, the confirmed key is %s", ErrHostKeyMismatch, Fingerprint(key), Fingerprint(confirmed))
	}
}
