//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/hostsetup"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
)

// setupTarget is a host as an operator has it before "Add host": sshd, sudo,
// the provenum-collect package, and an admin user with sudo.
const setupTarget = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-server sudo /pkg/provenum-collect_*_$ARCH.deb >/dev/null
useradd --create-home --shell /bin/bash admin
echo 'admin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/admin
mkdir -p /run/sshd
ssh-keygen -A
exec /usr/sbin/sshd -D -e
`

// startImage runs script in a container of image with port 22 published on
// 127.0.0.1 and the packages in /pkg.
func startImage(ctx context.Context, t *testing.T, image, script string) (string, string, int) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::22", "-e", "ARCH="+runtime.GOARCH,
		"-v", packageDir(t)+":/pkg:ro", image, "sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	id := strings.TrimSpace(string(out))
	cleanup := context.WithoutCancel(ctx)
	t.Cleanup(func() { _ = exec.CommandContext(cleanup, "docker", "rm", "-f", id).Run() })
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

// runAs runs the command text as it is pasted into a shell, as user ("" for
// root) with shell (bash or sh), and returns the combined output.
func runAs(ctx context.Context, id, user, shell, command string) (string, error) {
	args := []string{"exec"}
	if user != "" {
		args = append(args, "-u", user)
	}
	b, err := exec.CommandContext(ctx, "docker", append(args, id, shell, "-c", command)...).CombinedOutput()
	return string(b), err
}

// hostState is what the setup command may change on a host.
const hostState = `getent passwd provenum-collect || echo 'no user provenum-collect'
getent group provenum-collect || echo 'no group provenum-collect'
getent passwd provenum || echo 'no user provenum'
ls -lan --time-style=+ /var/lib/provenum-collect /var/lib/provenum-collect/.ssh 2>&1
sha256sum /var/lib/provenum-collect/.ssh/authorized_keys /etc/sudoers.d/provenum-collect 2>&1
stat -c '%n %U:%G %a' /var/lib/provenum-collect/.ssh /var/lib/provenum-collect/.ssh/authorized_keys /etc/sudoers.d/provenum-collect 2>&1
ls -A /var/lib/provenum /var/lib/provenum/.ssh 2>&1
true`

// TestHostSetupCommand runs the setup command of the web UI on Debian 12 and
// Ubuntu 24.04, as a user with sudo and again as root, collects from the
// host in SSH installed mode, and removes everything again.
func TestHostSetupCommand(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	for _, image := range []string{"debian:12", "ubuntu:24.04"} {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			_, priv, _ := ed25519.GenerateKey(rand.Reader)
			signer, _ := gossh.NewSignerFromKey(priv)
			command, err := hostsetup.Command(strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))) + " provenum")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			defer cancel()
			id, host, port := startImage(ctx, t, image, setupTarget)
			keys := waitForKeys(ctx, t, id, hostsetup.User, host, port)

			first, err := runAs(ctx, id, "admin", "bash", command)
			if err != nil || !strings.Contains(first, "provenum: done.") {
				t.Fatalf("as a user with sudo: %v\n%s", err, first)
			}
			// Every key sshd offers is printed with its type, as Provenum
			// matches the pasted lines.
			for _, k := range keys {
				typ := map[string]string{gossh.KeyAlgoED25519: "(ED25519)", gossh.KeyAlgoECDSA256: "(ECDSA)", gossh.KeyAlgoRSA: "(RSA)"}[k.Type()]
				if !strings.Contains(first, sshprov.Fingerprint(k)) || typ == "" || !strings.Contains(first, typ) {
					t.Errorf("fingerprint of the %s key not printed:\n%s", k.Type(), first)
				}
			}
			state, _ := runAs(ctx, id, "", "sh", hostState)
			if !strings.Contains(state, ":/var/lib/provenum-collect:/bin/sh") || !strings.Contains(state, "/var/lib/provenum-collect/.ssh provenum-collect:provenum-collect 700") ||
				!strings.Contains(state, "/var/lib/provenum-collect/.ssh/authorized_keys provenum-collect:provenum-collect 600") ||
				!strings.Contains(state, "/etc/sudoers.d/provenum-collect root:root 440") {
				t.Errorf("after the setup command:\n%s", state)
			}
			if shadow, _ := runAs(ctx, id, "", "sh", "getent shadow provenum-collect | cut -d: -f2"); strings.TrimSpace(shadow) != "*" {
				t.Errorf("password field %q, want * (key login only)", shadow)
			}
			if left, _ := runAs(ctx, id, "", "sh", "ls -A /tmp"); strings.TrimSpace(left) != "" {
				t.Errorf("left in /tmp: %s", left)
			}

			// Again, as root and with sh: same output, nothing changed.
			second, err := runAs(ctx, id, "", "sh", command)
			if err != nil || second != first {
				t.Errorf("second run as root: %v\n%s\nfirst:\n%s", err, second, first)
			}
			if again, _ := runAs(ctx, id, "", "sh", hostState); again != state {
				t.Errorf("the second run changed the host:\n%s\nbefore:\n%s", again, state)
			}

			target := sshprov.Target{Name: "setup-target", Address: host, Port: port, User: hostsetup.User, HostKey: keys[0]}
			res, err := sshprov.Collector{Signer: signer}.Installed(ctx, target)
			if err != nil {
				t.Fatalf("collect: %v\nstderr: %s", err, res.Stderr)
			}
			var s model.Snapshot
			if err := json.Unmarshal(res.Snapshot, &s); err != nil || !s.Agent.Root || s.Host == nil || s.Host.OS == nil ||
				s.Host.OS.ID != strings.Split(image, ":")[0] || len(s.Packages) == 0 {
				t.Fatalf("snapshot: %v root=%v host=%+v", err, s.Agent.Root, s.Host)
			}
			assertOnlyCollect(ctx, t, id, hostsetup.User, signer, host, port, keys[0])

			out, err := runAs(ctx, id, "admin", "bash", hostsetup.Removal)
			if err != nil || !strings.Contains(out, "removed the user provenum-collect") {
				t.Fatalf("removal: %v\n%s", err, out)
			}
			if after, _ := runAs(ctx, id, "", "sh", hostState); !strings.Contains(after, "no user provenum-collect") || !strings.Contains(after, "no group provenum-collect") ||
				!strings.Contains(after, "ls: cannot access '/var/lib/provenum-collect'") || !strings.Contains(after, "sha256sum: /etc/sudoers.d/provenum-collect: No such file") {
				t.Errorf("after the removal:\n%s", after)
			}
			if _, err := (sshprov.Collector{Signer: signer}).Installed(ctx, target); err == nil || !strings.Contains(err.Error(), "refused") {
				t.Errorf("collect after the removal: %v", err)
			}
		})
	}
}

// TestHostSetupCommandRefuses checks that the setup command stops with a
// clear message and changes nothing when sudo is missing (as root and as a
// user), the package is missing, a user provenum-collect has another home,
// its home belongs to another user (an earlier setup with the user provenum),
// the host has no SSH host keys or runs another distribution; and that the
// removal keeps such a user provenum.
func TestHostSetupCommandRefuses(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := gossh.NewSignerFromKey(priv)
	command, err := hostsetup.Command(strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))) + " provenum")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	id, _, _ := startImage(ctx, t, "debian:12", "exec sleep infinity")
	root := func(script string) string {
		t.Helper()
		out, err := runAs(ctx, id, "", "sh", script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return out
	}
	root("export DEBIAN_FRONTEND=noninteractive && apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-server >/dev/null && useradd --create-home --shell /bin/bash plain")

	refuses := func(name, user, want string) {
		t.Helper()
		before := root(hostState)
		out, err := runAs(ctx, id, user, "bash", command)
		if err == nil || !strings.Contains(out, want) || !strings.Contains(out, "Nothing changed.") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if after := root(hostState); after != before {
			t.Errorf("%s changed the host:\n%s\nbefore:\n%s", name, after, before)
		}
	}
	refuses("no sudo, as root", "", "provenum: sudo is not installed.")
	refuses("no sudo, as a user", "plain", "provenum: sudo is not installed.")

	root("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends sudo >/dev/null")
	refuses("no package", "", "provenum: install the provenum-collect package first.")

	// A user provenum-collect with another home, and the home of an earlier
	// setup with the user provenum (before 2026-12-22): Provenum may still
	// collect from that host as provenum, so the command must not take the
	// home over.
	root("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /pkg/provenum-collect_*_" + runtime.GOARCH + ".deb >/dev/null 2>&1" +
		" && useradd --system --user-group --home-dir /srv/other --create-home provenum-collect")
	refuses("a user provenum-collect with another home", "", "provenum: a user provenum-collect with home /srv/other exists.")
	root("userdel provenum-collect && rm -rf /srv/other && useradd --system --user-group --home-dir /var/lib/provenum-collect --create-home provenum")
	refuses("the home of an earlier setup with the user provenum", "", "provenum: /var/lib/provenum-collect belongs to the user provenum")

	out, err := runAs(ctx, id, "", "bash", hostsetup.Removal)
	if err != nil || !strings.Contains(out, "No user provenum-collect here") {
		t.Errorf("removal on a host set up with the user provenum: %v\n%s", err, out)
	}
	if got := root("getent passwd provenum; ls -d /var/lib/provenum-collect"); !strings.Contains(got, ":/var/lib/provenum-collect:") {
		t.Errorf("the removal touched the user provenum or its home:\n%s", got)
	}

	root("userdel provenum && rm -rf /var/lib/provenum-collect && mkdir /root/keys && mv /etc/ssh/ssh_host_* /root/keys/")
	refuses("no host keys", "", "provenum: no SSH host keys in /etc/ssh")
	root("mv /root/keys/* /etc/ssh/ && rm /etc/os-release && printf 'ID=rocky\\nID_LIKE=\"rhel centos fedora\"\\n' > /etc/os-release")
	refuses("another distribution", "", "provenum: only Debian and Ubuntu are supported.")
}
