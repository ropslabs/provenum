package ssh

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestScanReturnsEveryKeyTypeBestFirst(t *testing.T) {
	ed, ec, rs := signer(t, "ed25519"), signer(t, "ecdsa"), signer(t, "rsa")
	d := startSSHD(t, []gossh.Signer{rs, ec, ed}, nil)
	keys, err := Scanner{Timeout: 5 * time.Second}.Scan(context.Background(), "provenum", d.addr, d.port)
	if err != nil {
		t.Fatal(err)
	}
	want := []gossh.PublicKey{ed.PublicKey(), ec.PublicKey(), rs.PublicKey()}
	if len(keys) != 3 {
		t.Fatalf("got %d keys", len(keys))
	}
	for i := range want {
		if Fingerprint(keys[i]) != Fingerprint(want[i]) {
			t.Errorf("key %d: %s, want %s (%s)", i, Fingerprint(keys[i]), Fingerprint(want[i]), want[i].Type())
		}
	}
	// The key round-trips through the stored form.
	k, err := ParseKey(FormatKey(keys[0]))
	if err != nil || Fingerprint(k) != Fingerprint(ed.PublicKey()) || !strings.HasPrefix(Fingerprint(k), "SHA256:") {
		t.Errorf("round trip: %v", err)
	}
}

func TestScanOnlyRSA(t *testing.T) {
	rs := signer(t, "rsa")
	d := startSSHD(t, []gossh.Signer{rs}, nil)
	keys, err := Scanner{Timeout: 5 * time.Second}.Scan(context.Background(), "provenum", d.addr, d.port)
	if err != nil || len(keys) != 1 || keys[0].Type() != gossh.KeyAlgoRSA {
		t.Fatalf("%v %v", keys, err)
	}
	if a := HostKeyAlgorithms(keys[0]); len(a) != 2 || a[0] != gossh.KeyAlgoRSASHA512 {
		t.Errorf("algorithms for RSA: %v (never ssh-rsa with SHA-1)", a)
	}
}

func TestScanUnreachable(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := port(t, ln)
	_ = ln.Close()
	_, err = Scanner{Timeout: 2 * time.Second}.Scan(context.Background(), "provenum", "127.0.0.1", closed)
	if !IsUnreachable(err) {
		t.Fatalf("closed port: %v", err)
	}

	// A port that accepts but never speaks SSH: the timeout applies.
	silent, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	start := time.Now()
	_, err = Scanner{Timeout: 300 * time.Millisecond}.Scan(context.Background(), "provenum", "127.0.0.1", port(t, silent))
	if !IsUnreachable(err) || time.Since(start) > 3*time.Second {
		t.Fatalf("silent port: %v after %v", err, time.Since(start))
	}
}

func TestPinnedHostKey(t *testing.T) {
	ed, other := signer(t, "ed25519"), signer(t, "ed25519")
	var presented gossh.PublicKey
	cb := PinnedHostKey(ed.PublicKey(), &presented)
	if err := cb("h:22", nil, ed.PublicKey()); err != nil {
		t.Errorf("confirmed key refused: %v", err)
	}
	err := cb("h:22", nil, other.PublicKey())
	if !errors.Is(err, ErrHostKeyMismatch) || presented == nil || Fingerprint(presented) != Fingerprint(other.PublicKey()) {
		t.Errorf("other key: %v %v", err, presented)
	}
}

func port(t *testing.T, ln net.Listener) int {
	t.Helper()
	a, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("not TCP: %v", ln.Addr())
	}
	return a.Port
}
