package ssh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// InstalledCommand is what the server asks a host in SSH installed mode to
// run. sshd runs the forced command from authorized_keys instead
// (restrict,command="sudo /usr/bin/provenum-collect"); sending the same
// string means a key without the forced command behaves identically and
// never passes arguments.
const InstalledCommand = "sudo /usr/bin/provenum-collect"

// Target is one host to collect from.
type Target struct {
	Name    string
	Address string
	Port    int
	User    string
	HostKey gossh.PublicKey // the confirmed key; nothing else is accepted
}

// Collector runs provenum-collect on hosts over SSH.
type Collector struct {
	Signer         gossh.Signer
	ConnectTimeout time.Duration // TCP connect and SSH handshake; default 15s
	Timeout        time.Duration // whole run; default 5m
	MaxOutput      int64         // snapshot size limit; default 64 MiB
	Dial           func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Result is the outcome of one collection.
type Result struct {
	Snapshot  []byte          // the JSON snapshot
	Presented gossh.PublicKey // the key the host presented on a host key mismatch
	Stderr    string          // warnings of provenum-collect (bounded)
}

const maxStderr = 64 << 10

// Snapshot errors.
var (
	ErrOutputTooLarge = errors.New("snapshot larger than the limit")
	ErrNotSnapshot    = errors.New("output is not a Provenum snapshot")
)

// Installed collects from a host in SSH installed mode.
func (c Collector) Installed(ctx context.Context, t Target) (Result, error) {
	return c.run(ctx, t, InstalledCommand)
}

func (c Collector) run(ctx context.Context, t Target, command string) (Result, error) {
	var res Result
	timeout, connect, limit := c.Timeout, c.ConnectTimeout, c.MaxOutput
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	if connect <= 0 {
		connect = 15 * time.Second
	}
	if limit <= 0 {
		limit = 64 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := c.connect(ctx, t, connect, &res.Presented)
	if err != nil {
		return res, err
	}
	defer func() { _ = client.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	sess, err := client.NewSession()
	if err != nil {
		return res, fmt.Errorf("%s: open session: %w", t.Name, err)
	}
	defer func() { _ = sess.Close() }()
	stdout := &limitBuffer{limit: limit}
	stderr := &limitBuffer{limit: maxStderr, truncate: true}
	sess.Stdout, sess.Stderr = stdout, stderr
	err = sess.Run(command)
	res.Stderr = strings.TrimSpace(stderr.String())
	switch {
	case stdout.over:
		return res, fmt.Errorf("%s: %w (%d MiB)", t.Name, ErrOutputTooLarge, limit>>20)
	case ctx.Err() != nil:
		return res, fmt.Errorf("%s: provenum-collect did not finish within %s", t.Name, timeout)
	case err != nil:
		return res, runError(t.Name, err, res.Stderr)
	}
	res.Snapshot = stdout.Bytes()
	if err := checkSnapshot(res.Snapshot); err != nil {
		return res, fmt.Errorf("%s: %w", t.Name, err)
	}
	return res, nil
}

func (c Collector) connect(ctx context.Context, t Target, timeout time.Duration, presented *gossh.PublicKey) (*gossh.Client, error) {
	if t.HostKey == nil {
		return nil, fmt.Errorf("%s: no confirmed host key", t.Name)
	}
	addr := net.JoinHostPort(t.Address, strconv.Itoa(t.Port))
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(cctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: cannot connect to %s: %w", t.Name, addr, err)
	}
	deadline, _ := cctx.Deadline()
	_ = conn.SetDeadline(deadline)
	cfg := &gossh.ClientConfig{
		User:              t.User,
		Auth:              []gossh.AuthMethod{gossh.PublicKeys(c.Signer)},
		HostKeyCallback:   PinnedHostKey(t.HostKey, presented),
		HostKeyAlgorithms: HostKeyAlgorithms(t.HostKey),
	}
	sc, chans, reqs, err := gossh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		if *presented != nil {
			return nil, fmt.Errorf("%s: %w: the host presented %s, the confirmed key is %s", t.Name, ErrHostKeyMismatch, Fingerprint(*presented), Fingerprint(t.HostKey))
		}
		if strings.Contains(err.Error(), "no common algorithm for host key") {
			return nil, fmt.Errorf("%s: %w: the host no longer offers a %s key", t.Name, ErrHostKeyMismatch, t.HostKey.Type())
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("%s: the server's SSH key was refused for user %s: add the line from `provenum init` to ~%s/.ssh/authorized_keys (the provenum_target role does this)", t.Name, t.User, t.User)
		}
		return nil, fmt.Errorf("%s: SSH handshake: %w", t.Name, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return gossh.NewClient(sc, chans, reqs), nil
}

// runError explains common setup problems from provenum-collect's exit.
func runError(name string, err error, stderr string) error {
	var exit *gossh.ExitError
	if !errors.As(err, &exit) {
		return fmt.Errorf("%s: run provenum-collect: %w", name, err)
	}
	hint := ""
	switch {
	case strings.Contains(stderr, "a password is required") || strings.Contains(stderr, "a terminal is required"):
		hint = `: sudo asks for a password; add the sudoers rule provenum ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""`
	case exit.ExitStatus() == 127 || strings.Contains(stderr, "command not found") || strings.Contains(stderr, "No such file"):
		hint = ": /usr/bin/provenum-collect is not installed (package provenum-collect)"
	}
	if len(stderr) > 500 {
		stderr = stderr[len(stderr)-500:]
	}
	return fmt.Errorf("%s: provenum-collect exited with status %d%s; stderr: %s", name, exit.ExitStatus(), hint, stderr)
}

// checkSnapshot makes sure the output is a snapshot this server understands.
func checkSnapshot(b []byte) error {
	var head struct {
		Schema     int               `json:"schema"`
		Collectors []json.RawMessage `json:"collectors"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return fmt.Errorf("%w: %v", ErrNotSnapshot, err) //nolint:errorlint // one wrapped sentinel; the cause is text
	}
	if head.Schema != 1 {
		return fmt.Errorf("%w: schema %d, this server reads schema 1", ErrNotSnapshot, head.Schema)
	}
	if len(head.Collectors) == 0 {
		return fmt.Errorf("%w: no collectors", ErrNotSnapshot)
	}
	return nil
}

// limitBuffer keeps at most limit bytes. Over the limit it either fails the
// write (the snapshot would be incomplete) or, with truncate, keeps the tail.
// The buffer is a field, not embedded: an embedded bytes.Buffer would bring
// ReadFrom along, and io.Copy would use it and bypass the limit.
type limitBuffer struct {
	buf      bytes.Buffer
	limit    int64
	truncate bool
	over     bool
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	if int64(b.buf.Len()+len(p)) > b.limit {
		if !b.truncate {
			b.over = true
			return 0, ErrOutputTooLarge
		}
		keep := slices.Concat(b.buf.Bytes(), p)
		if int64(len(keep)) > b.limit {
			keep = keep[int64(len(keep))-b.limit:]
		}
		b.buf.Reset()
		_, _ = b.buf.Write(keep)
		return len(p), nil
	}
	return b.buf.Write(p) //nolint:wrapcheck // bytes.Buffer never fails
}

func (b *limitBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitBuffer) String() string { return b.buf.String() }
