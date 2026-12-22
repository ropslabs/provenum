package ssh

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

const snapshot = `{"schema":1,"collected_at":"2026-12-03T10:00:00Z","agent":{"name":"provenum-collect"},"collectors":[{"name":"dpkg","status":"ok"}]}`

func target(d *testSSHD, key gossh.PublicKey) Target {
	return Target{Name: "web-01", Address: d.addr, Port: d.port, User: "provenum", HostKey: key}
}

func TestInstalledCollects(t *testing.T) {
	host, client := signer(t, "ed25519"), signer(t, "ed25519")
	d := startSSHD(t, []gossh.Signer{host, signer(t, "ecdsa")}, client.PublicKey())
	d.exec = func(_ string, _ io.Reader, stdout, stderr io.Writer) uint32 {
		_, _ = io.WriteString(stderr, "warning: not running as root\n")
		_, _ = io.WriteString(stdout, snapshot)
		return 0
	}
	res, err := Collector{Signer: client}.Installed(context.Background(), target(d, host.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Snapshot) != snapshot || res.Stderr != "warning: not running as root" {
		t.Errorf("%q %q", res.Snapshot, res.Stderr)
	}
	if len(d.commands) != 1 || d.commands[0] != "sudo /usr/bin/provenum-collect" {
		t.Errorf("commands sent: %q", d.commands)
	}
}

func TestInstalledRefusesOtherHostKey(t *testing.T) {
	host, client, confirmed := signer(t, "ed25519"), signer(t, "ed25519"), signer(t, "ed25519")
	d := startSSHD(t, []gossh.Signer{host}, client.PublicKey())
	res, err := Collector{Signer: client}.Installed(context.Background(), target(d, confirmed.PublicKey()))
	if !errors.Is(err, ErrHostKeyMismatch) || res.Presented == nil || Fingerprint(res.Presented) != Fingerprint(host.PublicKey()) {
		t.Fatalf("%v %v", err, res.Presented)
	}
	if len(d.commands) != 0 {
		t.Error("a command ran on a host with another key")
	}
	// The confirmed type is no longer offered at all.
	rsa := signer(t, "rsa")
	d2 := startSSHD(t, []gossh.Signer{host}, client.PublicKey())
	if _, err := (Collector{Signer: client}).Installed(context.Background(), target(d2, rsa.PublicKey())); !errors.Is(err, ErrHostKeyMismatch) {
		t.Errorf("key type gone: %v", err)
	}
}

func TestInstalledErrors(t *testing.T) {
	host, client := signer(t, "ed25519"), signer(t, "ed25519")
	for name, tt := range map[string]struct {
		exec    func(string, io.Reader, io.Writer, io.Writer) uint32
		limit   int64
		timeout time.Duration
		want    string
		is      error
	}{
		"sudo password": {exec: func(_ string, _ io.Reader, _, e io.Writer) uint32 {
			_, _ = io.WriteString(e, "sudo: a password is required\n")
			return 1
		}, want: "NOPASSWD: /usr/bin/provenum-collect"},
		"not installed": {exec: func(_ string, _ io.Reader, _, e io.Writer) uint32 {
			_, _ = io.WriteString(e, "sudo: /usr/bin/provenum-collect: command not found\n")
			return 1
		}, want: "not installed"},
		"too large": {exec: func(_ string, _ io.Reader, o, _ io.Writer) uint32 {
			_, _ = io.WriteString(o, strings.Repeat("x", 4096))
			return 0
		}, limit: 1024, is: ErrOutputTooLarge},
		"not a snapshot": {exec: func(_ string, _ io.Reader, o, _ io.Writer) uint32 {
			_, _ = io.WriteString(o, "Welcome to Ubuntu\n")
			return 0
		}, is: ErrNotSnapshot},
		"other schema": {exec: func(_ string, _ io.Reader, o, _ io.Writer) uint32 {
			_, _ = io.WriteString(o, `{"schema":2,"collectors":[{}]}`)
			return 0
		}, is: ErrNotSnapshot},
		"hangs": {exec: func(string, io.Reader, io.Writer, io.Writer) uint32 {
			time.Sleep(3 * time.Second)
			return 0
		}, timeout: 300 * time.Millisecond, want: "did not finish"},
	} {
		t.Run(name, func(t *testing.T) {
			d := startSSHD(t, []gossh.Signer{host}, client.PublicKey())
			d.exec = tt.exec
			_, err := Collector{Signer: client, MaxOutput: tt.limit, Timeout: tt.timeout}.Installed(context.Background(), target(d, host.PublicKey()))
			if err == nil || (tt.is != nil && !errors.Is(err, tt.is)) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "web-01") {
				t.Errorf("error names the host: %v", err)
			}
		})
	}
}

// The hint of a missing sudo rule names the SSH user stored for the host:
// provenum-collect for hosts set up since 2026-12-22, provenum for hosts set
// up before, which keep their user (ADR 0019 amendment).
func TestInstalledSudoHintNamesTheHostsUser(t *testing.T) {
	host, client := signer(t, "ed25519"), signer(t, "ed25519")
	for _, user := range []string{"provenum-collect", "provenum"} {
		t.Run(user, func(t *testing.T) {
			d := startSSHD(t, []gossh.Signer{host}, client.PublicKey())
			d.exec = func(_ string, _ io.Reader, _, e io.Writer) uint32 {
				_, _ = io.WriteString(e, "sudo: a password is required\n")
				return 1
			}
			tg := target(d, host.PublicKey())
			tg.User = user
			_, err := Collector{Signer: client}.Installed(context.Background(), tg)
			want := "the sudoers rule for " + user + " is missing (" + user + ` ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""`
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want %q", err, want)
			}
			other := map[string]string{"provenum": "provenum-collect ALL=", "provenum-collect": "rule for provenum "}[user]
			if strings.Contains(err.Error(), other) {
				t.Errorf("names another user: %v", err)
			}
		})
	}
}

func TestInstalledKeyRefused(t *testing.T) {
	host, client := signer(t, "ed25519"), signer(t, "ed25519")
	d := startSSHD(t, []gossh.Signer{host}, signer(t, "ed25519").PublicKey())
	_, err := Collector{Signer: client}.Installed(context.Background(), target(d, host.PublicKey()))
	if err == nil || !strings.Contains(err.Error(), "authorized_keys") {
		t.Errorf("got %v", err)
	}
}

func TestLimitBufferIsNotAReaderFrom(t *testing.T) {
	if _, ok := any(&limitBuffer{}).(io.ReaderFrom); ok {
		t.Fatal("limitBuffer implements io.ReaderFrom: io.Copy would bypass the limit")
	}
}

func TestLimitBufferKeepsTail(t *testing.T) {
	b := &limitBuffer{limit: 8, truncate: true}
	for _, s := range []string{"abc", "defgh", "ijk"} {
		_, _ = b.Write([]byte(s))
	}
	if b.String() != "defghijk" {
		t.Errorf("%q", b.String())
	}
}
