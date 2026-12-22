// Package hostsetup writes the commands an operator runs on a target to
// prepare it for SSH installed mode, and to undo that (ADR 0019).
//
// The setup command does on the host what the provenum_target role does,
// except installing the provenum-collect package, which it requires: the
// user provenum-collect, the server's key limited to provenum-collect, and
// the sudoers rule for provenum-collect without arguments. It then prints the
// host key fingerprints for the operator to paste into Provenum.
//
// The command holds nothing anyone typed: no host name, address or port, only
// the server's own public key, which Command checks. It downloads nothing,
// and a second run changes nothing.
package hostsetup

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/secrets"
)

// The user the server logs in as, its home and the sudoers file, as the
// provenum_target role sets them up. The user is not provenum: that is the
// Provenum server's own user (home /var/lib/provenum), and a server may
// inventory its own machine.
const (
	User        = "provenum-collect"
	Home        = "/var/lib/provenum-collect"
	SudoersFile = "/etc/sudoers.d/provenum-collect"
)

// keyPlaceholder is replaced by the authorized_keys line in setupTemplate.
const keyPlaceholder = "@AUTHORIZED_KEYS_LINE@"

// setupTemplate is the setup command. It first checks that sudo exists (so
// that it runs as root and as a user with sudo, and says clearly when sudo
// is missing: the forced command needs it too). The script under sudo
// checks everything before it changes anything: the distribution, the
// package, the SSH host keys, a user provenum-collect with another home,
// and a home that belongs to another user (an earlier setup with another
// user, such as provenum before 2026-12-22: Provenum keeps collecting from
// such a host with its stored user, so the command must not take the home
// over). The heredoc is quoted, so the shell the operator pastes into expands nothing
// in it.
const setupTemplate = `if command -v sudo >/dev/null 2>&1; then sudo sh -eu <<'EOF'
grep -Eqs '^ID="?(debian|ubuntu)"?$' /etc/os-release || { echo 'provenum: only Debian and Ubuntu are supported. Nothing changed.' >&2; exit 1; }
test -x /usr/bin/provenum-collect || { echo 'provenum: install the provenum-collect package first. Nothing changed.' >&2; exit 1; }
ls /etc/ssh/ssh_host_*_key.pub >/dev/null 2>&1 || { echo 'provenum: no SSH host keys in /etc/ssh (is openssh-server installed?). Nothing changed.' >&2; exit 1; }
home=$(getent passwd provenum-collect | cut -d: -f6)
if [ -n "$home" ] && [ "$home" != /var/lib/provenum-collect ]; then
  echo "provenum: a user provenum-collect with home $home exists. Nothing changed." >&2; exit 1
fi
owner=$(stat -c %U /var/lib/provenum-collect 2>/dev/null || true)
if [ -n "$owner" ] && [ "$owner" != provenum-collect ]; then
  echo "provenum: /var/lib/provenum-collect belongs to the user $owner (an earlier setup with another user?). Nothing changed." >&2; exit 1
fi
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
printf '%s\n' '` + keyPlaceholder + `' > "$t/authorized_keys"
printf '%s\n' 'provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""' > "$t/sudoers"
visudo -cqf "$t/sudoers"
[ -n "$home" ] || useradd --system --user-group --home-dir /var/lib/provenum-collect --create-home --shell /bin/sh --password '*' provenum-collect
install -d -m 700 -o provenum-collect -g provenum-collect /var/lib/provenum-collect/.ssh
install -m 600 -o provenum-collect -g provenum-collect "$t/authorized_keys" /var/lib/provenum-collect/.ssh/authorized_keys
install -m 440 -o root -g root "$t/sudoers" /etc/sudoers.d/provenum-collect
echo 'provenum: done. Paste these lines into Provenum to confirm the host key:'
for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$k"; done
EOF
else echo 'provenum: sudo is not installed. Provenum runs the collector with sudo: install it as root (apt-get install sudo), then run this again. Nothing changed.' >&2; false; fi
`

// Removal undoes the setup command on a host. It deletes the user
// provenum-collect and its home only when the home is
// /var/lib/provenum-collect, and never touches the user provenum: on a
// Provenum server that is the server's (home /var/lib/provenum, the data).
// The package stays; it is removed separately (apt purge provenum-collect).
const Removal = `sudo sh -eu <<'EOF'
rm -f /etc/sudoers.d/provenum-collect
if [ "$(getent passwd provenum-collect | cut -d: -f6)" = /var/lib/provenum-collect ]; then
  userdel provenum-collect
  rm -rf /var/lib/provenum-collect
  echo 'provenum: removed the user provenum-collect with its key, and the sudoers rule.'
else
  echo 'provenum: removed the sudoers rule, if any. No user provenum-collect here: nothing else changed.'
fi
EOF
`

// keyRe is the shape of a public key in authorized_keys format without
// options: a type the server uses, base64 and an optional plain comment. It
// can hold no quote, space-separated option or line break, so the key cannot
// end the single-quoted string it is put in.
var keyRe = regexp.MustCompile(`^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,3}( [A-Za-z0-9@._-]+)?$`)

// Command returns the setup command for the server's public key, in
// authorized_keys format without options (as `provenum init` stores it).
func Command(publicKey string) (string, error) {
	if !keyRe.MatchString(publicKey) {
		return "", fmt.Errorf("server public key %.40q: want an Ed25519 or ECDSA key in authorized_keys format without options", publicKey)
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey)); err != nil {
		return "", fmt.Errorf("server public key: %w", err)
	}
	return render(publicKey), nil
}

// render puts the authorized_keys line for publicKey into the template.
func render(publicKey string) string {
	return strings.Replace(setupTemplate, keyPlaceholder, secrets.ForcedCommand+" "+publicKey, 1)
}
