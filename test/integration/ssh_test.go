//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/model"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/secrets"
)

// targetSetup prepares a Debian container the way the provenum_target role
// prepares a host: user provenum, the pinned key line, and a sudoers rule
// for exactly /usr/bin/provenum-collect without arguments.
const targetSetup = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-server sudo >/dev/null
useradd --create-home --shell /bin/bash provenum
install -d -m 700 -o provenum -g provenum /home/provenum/.ssh
printf '%s\n' "$KEYLINE" > /home/provenum/.ssh/authorized_keys
chown provenum:provenum /home/provenum/.ssh/authorized_keys
chmod 600 /home/provenum/.ssh/authorized_keys
printf '%s\n' 'provenum ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""' > /etc/sudoers.d/provenum
chmod 440 /etc/sudoers.d/provenum
visudo -cf /etc/sudoers.d/provenum
mkdir -p /run/sshd
ssh-keygen -A
exec /usr/sbin/sshd -D -e
`

// TestSSHInstalledMode runs the SSH provider against a real OpenSSH server
// with the forced command and checks that the pinned key yields inventory
// only: no other command, no PTY, no forwarding, no arguments.
func TestSSHInstalledMode(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	bin := buildBinary(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyLine := secrets.ForcedCommand + " " + strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::22",
		"-e", "KEYLINE="+keyLine, "-v", bin+":/usr/bin/provenum-collect:ro",
		"debian:12", "sh", "-c", targetSetup).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), "docker", "rm", "-f", id).Run() })
	pb, err := exec.CommandContext(ctx, "docker", "port", id, "22/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(strings.Split(string(pb), "\n")[0]))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)

	// Wait for sshd (apt-get runs first), then take its Ed25519 key, as an
	// operator would after comparing fingerprints.
	var keys []gossh.PublicKey
	for deadline := time.Now().Add(5 * time.Minute); ; {
		keys, err = sshprov.Scanner{Timeout: 3 * time.Second}.Scan(ctx, "provenum", host, port)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := exec.CommandContext(ctx, "docker", "logs", id).CombinedOutput()
			t.Fatalf("sshd did not come up: %v\n%s", err, logs)
		}
		time.Sleep(2 * time.Second)
	}
	if keys[0].Type() != gossh.KeyAlgoED25519 || len(keys) < 2 {
		t.Fatalf("offered keys: %d, first %s", len(keys), keys[0].Type())
	}
	target := sshprov.Target{Name: "target", Address: host, Port: port, User: "provenum", HostKey: keys[0]}

	t.Run("collect", func(t *testing.T) {
		res, err := sshprov.Collector{Signer: signer}.Installed(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		var s model.Snapshot
		if err := json.Unmarshal(res.Snapshot, &s); err != nil {
			t.Fatal(err)
		}
		if !s.Agent.Root || s.Host == nil || s.Host.OS == nil || s.Host.OS.ID != "debian" || len(s.Packages) == 0 {
			t.Errorf("snapshot: root=%v host=%+v packages=%d", s.Agent.Root, s.Host, len(s.Packages))
		}
	})

	t.Run("wrong host key", func(t *testing.T) {
		pub2, _, _ := ed25519.GenerateKey(rand.Reader)
		k2, _ := gossh.NewPublicKey(pub2)
		other := target
		other.HostKey = k2 // an Ed25519 key, but not the one this host has
		if _, err := (sshprov.Collector{Signer: signer}).Installed(ctx, other); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
			t.Errorf("got %v", err)
		}
	})

	client, err := gossh.Dial("tcp", net.JoinHostPort(host, portStr), &gossh.ClientConfig{
		User: "provenum", Auth: []gossh.AuthMethod{gossh.PublicKeys(signer)},
		HostKeyCallback: gossh.FixedHostKey(keys[0]), HostKeyAlgorithms: []string{gossh.KeyAlgoED25519}, Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	t.Run("no other command", func(t *testing.T) {
		for _, cmd := range []string{"echo PWNED; id", "sudo /usr/bin/provenum-collect -root /tmp -version", "/bin/sh"} {
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := sess.Output(cmd)
			_ = sess.Close()
			var s model.Snapshot
			if strings.Contains(string(b), "PWNED") || json.Unmarshal(b, &s) != nil || s.Schema != 1 || s.Host == nil {
				t.Errorf("%q did not run the forced command: %.200s", cmd, b)
			}
		}
	})

	t.Run("no pty", func(t *testing.T) {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		if err := sess.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err == nil {
			t.Error("PTY granted despite restrict")
		}
	})

	t.Run("no forwarding", func(t *testing.T) {
		if c, err := client.Dial("tcp", "127.0.0.1:22"); err == nil {
			_ = c.Close()
			t.Error("port forwarding allowed despite restrict")
		}
	})

	t.Run("sudo only without arguments", func(t *testing.T) {
		run := func(args ...string) (string, error) {
			b, err := exec.CommandContext(ctx, "docker", append([]string{"exec", "-u", "provenum", id}, args...)...).CombinedOutput()
			return string(b), err
		}
		if out, err := run("sh", "-c", "sudo -n /usr/bin/provenum-collect > /dev/null"); err != nil {
			t.Errorf("without arguments: %v\n%s", err, out)
		}
		for _, args := range [][]string{
			{"sudo", "-n", "/usr/bin/provenum-collect", "-version"},
			{"sudo", "-n", "/usr/bin/provenum-collect", "-root", "/tmp"},
			{"sudo", "-n", "/bin/sh", "-c", "id"},
		} {
			if out, err := run(args...); err == nil {
				t.Errorf("%v allowed:\n%s", args, out)
			}
		}
	})
}

// evalSetup prepares a host for SSH temporary mode (evaluation): a user
// with passwordless sudo and a plain key; /tmp is mounted noexec.
const evalSetup = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-server sudo >/dev/null
useradd --create-home --shell /bin/bash eval
install -d -m 700 -o eval -g eval /home/eval/.ssh
printf '%s\n' "$KEYLINE" > /home/eval/.ssh/authorized_keys
chown eval:eval /home/eval/.ssh/authorized_keys
printf '%s\n' 'eval ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/eval
chmod 440 /etc/sudoers.d/eval
mkdir -p /run/sshd
ssh-keygen -A
exec /usr/sbin/sshd -D -e
`

// startTarget runs a Debian container with sshd and returns its id and port.
func startTarget(ctx context.Context, t *testing.T, script, keyLine string, extra ...string) (string, string, int) {
	t.Helper()
	args := append([]string{"run", "-d", "--rm", "-p", "127.0.0.1::22", "-e", "KEYLINE=" + keyLine}, extra...)
	out, err := exec.CommandContext(ctx, "docker", append(args, "debian:12", "sh", "-c", script)...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), "docker", "rm", "-f", id).Run() })
	pb, err := exec.CommandContext(ctx, "docker", "port", id, "22/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(strings.Split(string(pb), "\n")[0]))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	return id, host, port
}

func waitForKeys(ctx context.Context, t *testing.T, id, user, host string, port int) []gossh.PublicKey {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Minute); ; {
		keys, err := sshprov.Scanner{Timeout: 3 * time.Second}.Scan(ctx, user, host, port)
		if err == nil {
			return keys
		}
		if time.Now().After(deadline) {
			logs, _ := exec.CommandContext(ctx, "docker", "logs", id).CombinedOutput()
			t.Fatalf("sshd did not come up: %v\n%s", err, logs)
		}
		time.Sleep(2 * time.Second)
	}
}

// TestSSHTemporaryMode copies the collector to a host whose /tmp is noexec,
// runs it and checks that nothing of Provenum remains afterwards.
func TestSSHTemporaryMode(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	bin := buildBinary(t)
	dir := t.TempDir()
	name := "provenum-collect-linux-" + runtime.GOARCH
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil { //nolint:gosec // G306: a collector binary
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bins, err := sshprov.LoadBinaries(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := gossh.NewSignerFromKey(priv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	id, host, port := startTarget(ctx, t, evalSetup, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))),
		"--tmpfs", "/tmp:rw,noexec,nosuid")
	keys := waitForKeys(ctx, t, id, "eval", host, port)
	target := sshprov.Target{Name: "eval-target", Address: host, Port: port, User: "eval", HostKey: keys[0]}

	res, err := sshprov.Collector{Signer: signer, Binaries: bins}.Temporary(ctx, target)
	if err != nil {
		t.Fatalf("%v\nstderr: %s", err, res.Stderr)
	}
	var s model.Snapshot
	if err := json.Unmarshal(res.Snapshot, &s); err != nil || !s.Agent.Root || s.Host == nil || len(s.Packages) == 0 {
		t.Fatalf("snapshot: %v root=%v", err, s.Agent.Root)
	}
	ls := func(args ...string) string {
		b, _ := exec.CommandContext(ctx, "docker", append([]string{"exec", id}, args...)...).CombinedOutput()
		return string(b)
	}
	if out := ls("sh", "-c", "ls -A /home/eval /tmp; find / -xdev -name 'provenum-collect*' 2>/dev/null"); strings.Contains(out, "provenum") {
		t.Errorf("something of Provenum remains on the host:\n%s", out)
	}

	// With /tmp as the run directory the noexec mount is detected.
	_, err = sshprov.Collector{Signer: signer, Binaries: bins, TempDir: "/tmp"}.Temporary(ctx, target)
	if err == nil || !strings.Contains(err.Error(), "noexec") {
		t.Errorf("noexec /tmp: %v", err)
	}
	if out := ls("ls", "-A", "/tmp"); strings.TrimSpace(out) != "" {
		t.Errorf("left in /tmp: %s", out)
	}
}
