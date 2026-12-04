package ssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// testSSHD is a minimal in-process SSH server for tests.
type testSSHD struct {
	addr string
	port int
	// exec handles an "exec" request; it writes to stdout/stderr and returns
	// the exit status.
	exec func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32

	mu       sync.Mutex
	commands []string
}

func signer(t *testing.T, kind string) gossh.Signer {
	t.Helper()
	var key any
	switch kind {
	case "ed25519":
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		key = k
	case "ecdsa":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		key = k
	case "rsa":
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		key = k
	}
	s, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startSSHD serves hostKeys; clientKey (may be nil) is the only key allowed to
// log in.
func startSSHD(t *testing.T, hostKeys []gossh.Signer, clientKey gossh.PublicKey) *testSSHD {
	t.Helper()
	cfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if clientKey != nil && string(key.Marshal()) == string(clientKey.Marshal()) {
				return &gossh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	for _, k := range hostKeys {
		cfg.AddHostKey(k)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	d := &testSSHD{addr: host}
	d.port, _ = strconv.Atoi(port)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c, cfg)
		}
	}()
	return d
}

func (d *testSSHD) serve(c net.Conn, cfg *gossh.ServerConfig) {
	defer func() { _ = c.Close() }()
	_, chans, reqs, err := gossh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go gossh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(gossh.UnknownChannelType, "only sessions")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range chReqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var payload struct{ Command string }
				_ = gossh.Unmarshal(req.Payload, &payload)
				_ = req.Reply(true, nil)
				d.mu.Lock()
				d.commands = append(d.commands, payload.Command)
				d.mu.Unlock()
				status := uint32(127)
				if d.exec != nil {
					status = d.exec(payload.Command, ch, ch, ch.Stderr())
				}
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], status)
				_, _ = ch.SendRequest("exit-status", false, b[:])
				return
			}
		}()
	}
}
