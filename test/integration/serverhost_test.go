//go:build integration

package integration

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/hostsetup"
	"github.com/ropslabs/provenum/internal/server/secrets"
)

// serverState is what belongs to the Provenum server on its machine: its
// user, group, data, master key, and that its user has no sudo rights and
// no SSH key. Setting up or removing the collection user must leave it as
// it is.
const serverState = `getent passwd provenum; getent group provenum
stat -c '%n %U:%G %a' /var/lib/provenum /var/lib/provenum/provenum.db /var/lib/provenum/marker /etc/provenum/master.key
cat /var/lib/provenum/marker
ls -A /var/lib/provenum/.ssh 2>&1
sudo -n -l -U provenum 2>&1
true`

// collectState names what of the collection setup is on the host.
const collectState = `dpkg-query -W -f '${Status}' provenum-collect 2>/dev/null | grep -q 'ok installed' && echo package
getent passwd provenum-collect >/dev/null && echo user
test -e /var/lib/provenum-collect && echo home
test -e /etc/sudoers.d/provenum-collect && echo sudoers
true`

// TestServerAndCollectorOnOneHost installs the server package (running
// under systemd, with its user provenum) and the collector on one host,
// prepares the host for SSH installed mode once with the setup command and
// once with the provenum_target role, lets the running server scan its own
// machine, and removes the setup again. The server's user, home and data
// stay as they were, and the server keeps running.
func TestServerAndCollectorOnOneHost(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	pkgs := packageDir(t)
	roles, err := filepath.Abs(filepath.Join("..", "..", "deploy", "ansible"))
	if err != nil {
		t.Fatal(err)
	}
	debs, _ := filepath.Glob(filepath.Join(pkgs, "provenum-collect_*_"+runtime.GOARCH+".deb"))
	collectDeb := "/pkg/" + filepath.Base(debs[0])

	for _, via := range []string{"command", "role"} {
		t.Run(via, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
			defer cancel()
			packages := "curl openssh-server sudo"
			if via == "role" {
				packages += " ansible-core python3-apt"
			}
			id := startSystemd(ctx, t, packages, "-v", pkgs+":/pkg:ro", "-v", roles+":/ansible:ro")
			run := func(script string) string {
				t.Helper()
				out, err := dockerExec(ctx, id, script)
				if err != nil {
					t.Fatalf("%s: %v\n%s", script, err, out)
				}
				return out
			}
			healthy := func(when string) {
				t.Helper()
				var health string
				for range 20 {
					health, _ = dockerExec(ctx, id, "systemctl is-active provenum && curl -fsS http://127.0.0.1:8080/healthz")
					if strings.Contains(health, `"ok"`) {
						return
					}
					time.Sleep(time.Second)
				}
				t.Fatalf("server %s: %s\n%s", when, health, run("journalctl -u provenum -o cat --no-pager | tail -20"))
			}

			// The server, as install.md sets it up; the token for the CLI goes
			// to a file of its own and from there to `provenum login`.
			pkg := "/pkg/provenum_*_" + runtime.GOARCH + ".deb"
			if via == "command" {
				pkg += " " + collectDeb
			}
			run("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq " + pkg + " >/dev/null 2>&1")
			run("provenum init --service-user provenum --master-key file --credentials-file /root/creds.txt --token-file /root/token.txt >/dev/null")
			run("systemctl enable --now provenum 2>&1 && systemctl is-active ssh")
			healthy("after the start")
			run("echo data > /var/lib/provenum/marker && chown provenum:provenum /var/lib/provenum/marker && chmod 600 /var/lib/provenum/marker")
			run("provenum login --server http://127.0.0.1:8080 < /root/token.txt >/dev/null")
			before := run(serverState)
			if !strings.Contains(before, ":/var/lib/provenum:/usr/sbin/nologin") || !strings.Contains(before, "provenum is not allowed to run sudo") {
				t.Fatalf("the server before the setup:\n%s", before)
			}
			line := strings.TrimSpace(run("provenum ssh-key --authorized-keys"))
			pub := strings.TrimPrefix(line, secrets.ForcedCommand+" ")
			if pub == line {
				t.Fatalf("provenum ssh-key: %s", line)
			}

			switch via {
			case "command":
				command, err := hostsetup.Command(pub)
				if err != nil {
					t.Fatal(err)
				}
				if out, err := runAs(ctx, id, "", "bash", command); err != nil || !strings.Contains(out, "provenum: done.") {
					t.Fatalf("setup command: %v\n%s", err, out)
				}
			case "role":
				play := fmt.Sprintf(`cat > /root/play.yml <<'PLAY'
- hosts: localhost
  connection: local
  gather_facts: false
  roles: [provenum_target]
  vars:
    provenum_target_deb: %s
    provenum_target_server_key: "%s"
PLAY
`, collectDeb, pub)
				run(play)
				playbook := "cd /root && ANSIBLE_ROLES_PATH=/ansible/roles ANSIBLE_NOCOLOR=1 ansible-playbook -i localhost, /root/play.yml"
				// With the server's user the role stops before it changes
				// anything: not even the package is installed.
				out, err := dockerExec(ctx, id, playbook+" -e provenum_target_user=provenum 2>&1")
				if err == nil || !strings.Contains(out, "A user provenum with home /var/lib/provenum exists. Nothing changed.") {
					t.Errorf("the role with the server's user: %v\n%s", err, out)
				}
				if got := run(serverState); got != before {
					t.Errorf("the refused role changed the server:\n%s\nbefore:\n%s", got, before)
				}
				if out := run(collectState); out != "" {
					t.Errorf("the refused role changed the host:\n%s", out)
				}
				for i, name := range []string{"first", "second"} {
					out, err := dockerExec(ctx, id, playbook+" 2>&1")
					if err != nil {
						t.Fatalf("%s run of the role: %v\n%s", name, err, out)
					}
					if i == 1 && !regexp.MustCompile(`localhost +: ok=\d+ +changed=0 .*failed=0`).MatchString(out) {
						t.Errorf("the second run of the role changed something:\n%s", out)
					}
				}
			}

			if got := run(serverState); got != before {
				t.Errorf("the setup changed the server:\n%s\nbefore:\n%s", got, before)
			}
			if out := run("getent passwd provenum-collect; sudo -n -l -U provenum-collect"); !strings.Contains(out, ":/var/lib/provenum-collect:/bin/sh") ||
				!strings.Contains(out, `(root) NOPASSWD: /usr/bin/provenum-collect ""`) {
				t.Errorf("the collection user:\n%s", out)
			}

			// The running server scans its own machine, with the default user
			// of `hosts add` and the fingerprint read on the host.
			fp := strings.TrimSpace(run("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2"))
			if out := run("provenum hosts add self --address 127.0.0.1 --fingerprint " + fp); !strings.Contains(out, "user provenum-collect") || !strings.Contains(out, "Host key confirmed") {
				t.Errorf("hosts add:\n%s", out)
			}
			if out, err := dockerExec(ctx, id, "provenum scan self 2>&1"); err != nil || !strings.Contains(out, "ok       self") {
				t.Fatalf("scan of the server's own machine: %v\n%s", err, out)
			}
			healthy("after the scan")
			if got := run(serverState); got != before {
				t.Errorf("the scan changed the server:\n%s\nbefore:\n%s", got, before)
			}

			out, err := runAs(ctx, id, "", "bash", hostsetup.Removal)
			if err != nil || !strings.Contains(out, "removed the user provenum-collect") {
				t.Fatalf("removal: %v\n%s", err, out)
			}
			healthy("after the removal")
			if got := run(serverState); got != before {
				t.Errorf("the removal changed the server:\n%s\nbefore:\n%s", got, before)
			}
			if out := run(collectState); out != "package\n" {
				t.Errorf("after the removal, only the package may be left:\n%s", out)
			}
			// The server can no longer collect, and says so.
			if out, err := dockerExec(ctx, id, "provenum scan self 2>&1"); err == nil || !strings.Contains(out, "failed") {
				t.Errorf("scan after the removal: %v\n%s", err, out)
			}
			healthy("after the failed scan")

			// The home of an earlier setup with another user (as provenum on
			// a host set up before 2026-12-22): the role stops, as the
			// command does (TestHostSetupCommandRefuses).
			if via == "role" {
				run("useradd --system --user-group --home-dir /var/lib/provenum-collect --create-home earlier")
				out, err := dockerExec(ctx, id, "cd /root && ANSIBLE_ROLES_PATH=/ansible/roles ANSIBLE_NOCOLOR=1 ansible-playbook -i localhost, /root/play.yml 2>&1")
				if err == nil || !strings.Contains(out, "/var/lib/provenum-collect belongs to the user earlier (an earlier setup with another user?). Nothing changed.") {
					t.Errorf("the role on the home of another user: %v\n%s", err, out)
				}
				if out := run(collectState); out != "package\nhome\n" {
					t.Errorf("the refused role changed the host:\n%s", out)
				}
			}
		})
	}
}
