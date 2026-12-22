//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"regexp"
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

// packageDir holds the .deb files from `make debs` (make integration builds
// them for the host's architecture).
func packageDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "bin", "packages"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"provenum", "provenum-collect"} {
		if m, _ := filepath.Glob(filepath.Join(dir, pkg+"_*_"+runtime.GOARCH+".deb")); len(m) != 1 {
			t.Fatalf("want one %s_*_%s.deb in %s, found %d: run make debs DEB_ARCHES=%s", pkg, runtime.GOARCH, dir, len(m), runtime.GOARCH)
		}
	}
	return dir
}

func dockerExec(ctx context.Context, id string, script string) (string, error) {
	b, err := exec.CommandContext(ctx, "docker", "exec", id, "sh", "-c", script).CombinedOutput()
	return string(b), err
}

// roleSetup installs ansible-core in a Debian container and applies the
// provenum_target role to it, twice (the second run must change nothing),
// then runs sshd.
const roleSetup = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ansible-core python3-apt openssh-server >/dev/null
cat > /tmp/play.yml <<PLAY
- hosts: localhost
  connection: local
  gather_facts: false
  roles: [provenum_target]
  vars:
    provenum_target_deb: $(ls /pkg/provenum-collect_*_$ARCH.deb)
    provenum_target_server_key: "$KEYLINE"
PLAY
export ANSIBLE_ROLES_PATH=/ansible/roles ANSIBLE_NOCOLOR=1
ansible-playbook -i localhost, /tmp/play.yml > /tmp/first.log 2>&1 || { cat /tmp/first.log; exit 1; }
ansible-playbook -i localhost, /tmp/play.yml > /tmp/second.log 2>&1 || { cat /tmp/second.log; exit 1; }
mkdir -p /run/sshd
ssh-keygen -A
exec /usr/sbin/sshd -D -e
`

// TestAnsibleRoleSSHInstalled prepares a host with the provenum_target role
// and the provenum-collect package, then collects from it over SSH and
// checks the restrictions of the server key.
func TestAnsibleRoleSSHInstalled(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	pkgs := packageDir(t)
	roles, err := filepath.Abs(filepath.Join("..", "..", "deploy", "ansible"))
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := gossh.NewSignerFromKey(priv)
	pub := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))) + " provenum"

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	id, host, port := startTarget(ctx, t, roleSetup, pub, "-e", "ARCH="+runtime.GOARCH,
		"-v", pkgs+":/pkg:ro", "-v", roles+":/ansible:ro")
	keys := waitForKeys(ctx, t, id, hostsetup.User, host, port)

	if out, _ := dockerExec(ctx, id, "cat /tmp/second.log"); !regexp.MustCompile(`localhost +: ok=\d+ +changed=0 .*failed=0`).MatchString(out) {
		t.Errorf("the second run of the role changed something or failed:\n%s", out)
	}
	if out, err := dockerExec(ctx, id, `stat -c '%U %a' /var/lib/provenum-collect/.ssh/authorized_keys /etc/sudoers.d/provenum-collect; cat /var/lib/provenum-collect/.ssh/authorized_keys; getent passwd provenum-collect`); err != nil ||
		!strings.Contains(out, "provenum-collect 600\nroot 440\n") || !strings.Contains(out, `restrict,command="sudo /usr/bin/provenum-collect" ssh-ed25519 `) ||
		!strings.Contains(out, ":/var/lib/provenum-collect:/bin/sh") {
		t.Errorf("files set up by the role: %v\n%s", err, out)
	}

	target := sshprov.Target{Name: "role-target", Address: host, Port: port, User: hostsetup.User, HostKey: keys[0]}
	res, err := sshprov.Collector{Signer: signer}.Installed(ctx, target)
	if err != nil {
		t.Fatalf("%v\nstderr: %s", err, res.Stderr)
	}
	var s model.Snapshot
	if err := json.Unmarshal(res.Snapshot, &s); err != nil || !s.Agent.Root || len(s.Packages) == 0 {
		t.Fatalf("snapshot: %v root=%v packages=%d", err, s.Agent.Root, len(s.Packages))
	}
	installed := false
	for _, p := range s.Packages {
		installed = installed || (p.Name == "provenum-collect" && p.Status == "installed")
	}
	if !installed {
		t.Error("the snapshot does not list the provenum-collect package")
	}
	assertOnlyCollect(ctx, t, id, hostsetup.User, signer, host, port, keys[0])
}

// startSystemd runs a Debian 12 container with systemd as PID 1 and the
// packages apt installs first (space-separated), and waits until systemd is
// up. extra are more docker run options (mounts).
func startSystemd(ctx context.Context, t *testing.T, packages string, extra ...string) string {
	t.Helper()
	args := append([]string{"run", "-d", "--rm", "--privileged", "--cgroupns=host",
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--tmpfs", "/run", "--tmpfs", "/run/lock"}, extra...)
	args = append(args, "debian:12", "sh", "-c", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv "+
		packages+" >/dev/null && exec /lib/systemd/systemd")
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	id := strings.TrimSpace(string(out))
	cleanup := context.WithoutCancel(ctx)
	t.Cleanup(func() { _ = exec.CommandContext(cleanup, "docker", "stop", "-t", "2", id).Run() })
	for deadline := time.Now().Add(10 * time.Minute); ; time.Sleep(3 * time.Second) {
		state, _ := dockerExec(ctx, id, "systemctl is-system-running 2>/dev/null")
		if s := strings.TrimSpace(state); s == "running" || s == "degraded" {
			return id
		}
		if time.Now().After(deadline) {
			t.Fatalf("systemd did not come up: %s", state)
		}
	}
}

// TestServerPackageUnderSystemd installs the provenum package on Debian 12
// with systemd as PID 1, initialises it and runs the hardened unit.
func TestServerPackageUnderSystemd(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	pkgs := packageDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	id := startSystemd(ctx, t, "curl", "-v", pkgs+":/pkg:ro")
	run := func(script string) string {
		t.Helper()
		out, err := dockerExec(ctx, id, script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return out
	}

	out2 := run("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /pkg/provenum_*_" + runtime.GOARCH + ".deb 2>&1")
	if !strings.Contains(out2, "provenum init --service-user provenum") {
		t.Errorf("install did not explain the next step:\n%s", out2)
	}
	if out := run("getent passwd provenum; systemctl is-enabled provenum || true; systemctl is-active provenum || true"); !strings.Contains(out, ":/var/lib/provenum:/usr/sbin/nologin") ||
		!strings.Contains(out, "disabled") || !strings.Contains(out, "inactive") {
		t.Errorf("after install (user, not enabled, not started):\n%s", out)
	}
	// The systemd credential modes are covered on a real host (VM
	// acceptance): in this container the service user cannot read
	// /run/credentials. The file key exercises the group-readable path.
	run("provenum init --service-user provenum --master-key file --credentials-file /root/creds.txt >/dev/null")
	run("systemctl enable --now provenum 2>&1")
	var health string
	for range 20 {
		health, _ = dockerExec(ctx, id, "curl -fsS http://127.0.0.1:8080/healthz")
		if strings.Contains(health, `"ok"`) {
			break
		}
		time.Sleep(time.Second)
	}
	if !strings.Contains(health, `"ok"`) {
		t.Fatalf("healthz: %s\n%s", health, run("journalctl -u provenum -o cat --no-pager | tail -20"))
	}
	if out := run("stat -c '%n %U:%G %a' /etc/provenum/master.key /var/lib/provenum /var/lib/provenum/provenum.db; stat -c %U /proc/$(systemctl show -p MainPID --value provenum)"); !strings.Contains(out, "/etc/provenum/master.key root:provenum 640") ||
		!strings.Contains(out, "/var/lib/provenum provenum:provenum 700") || !strings.Contains(out, "/var/lib/provenum/provenum.db provenum:provenum 600") ||
		!strings.HasSuffix(strings.TrimSpace(out), "provenum") {
		t.Errorf("ownership and modes:\n%s", out)
	}
	if out := run("journalctl -u provenum -o cat --no-pager"); !strings.Contains(out, "collectors for SSH temporary mode") || !strings.Contains(out, "arches") {
		t.Errorf("the server did not load the packaged collectors:\n%s", out)
	}
	sec := run("systemd-analyze security provenum.service --no-pager 2>&1 | tail -1")
	m := regexp.MustCompile(`Overall exposure level for provenum\.service: ([0-9.]+)`).FindStringSubmatch(sec)
	if m == nil {
		t.Fatalf("systemd-analyze security: %s", sec)
	}
	if score, _ := strconv.ParseFloat(m[1], 64); score > 2.5 {
		t.Errorf("exposure %s, want at most 2.5", sec)
	}
	t.Logf("systemd-analyze security: %s", strings.TrimSpace(sec))

	// An upgrade (here: the same package again) restarts the running server;
	// removing the package stops it and keeps the data.
	before := run("systemctl show -p MainPID --value provenum")
	run("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall /pkg/provenum_*_" + runtime.GOARCH + ".deb >/dev/null 2>&1")
	if after := run("sleep 2; systemctl is-active provenum; systemctl show -p MainPID --value provenum"); !strings.HasPrefix(after, "active") || strings.Contains(after, strings.TrimSpace(before)) {
		t.Errorf("after the upgrade (active, new PID; before %s):\n%s", before, after)
	}
	run("DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq provenum >/dev/null 2>&1")
	if out := run("systemctl is-active provenum || true; ls /var/lib/provenum /etc/provenum; getent passwd provenum"); !strings.Contains(out, "inactive") ||
		!strings.Contains(out, "provenum.db") || !strings.Contains(out, "master.key") || !strings.Contains(out, "provenum:") {
		t.Errorf("after purge (stopped, data, key and user kept):\n%s", out)
	}
}
