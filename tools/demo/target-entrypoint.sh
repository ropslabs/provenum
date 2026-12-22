#!/bin/sh
# Entry point of a demo target (docs/demo.md). Environment:
#   MODE     ssh-installed: user TARGET_USER (default provenum-collect), the
#            server's key line with the forced command and a sudoers rule for
#            provenum-collect only (as the provenum_target role sets up a
#            host; the collector is mounted at /usr/bin/provenum-collect);
#            ssh-temporary: user demo with passwordless sudo (evaluation
#            only: the server key is root here).
#   KEYLINE  the authorized_keys line from `provenum init`.
#   TARGET_USER  ssh-installed: the user the server logs in as (demo.sh
#            passes a host's stored user: provenum for one added before
#            2026-12-22).
# The host keys live in the volume /keys, so that a recreated container
# keeps them and the confirmed fingerprint stays valid.
set -eu
: "${MODE:?}" "${KEYLINE:?}"

if [ ! -f /keys/ssh_host_ed25519_key ]; then
	ssh-keygen -q -t ed25519 -N '' -f /keys/ssh_host_ed25519_key
fi
install -m 600 /keys/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
install -m 644 /keys/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub

case "$MODE" in
ssh-installed)
	user=${TARGET_USER:-provenum-collect}
	line=$KEYLINE
	rule="$user ALL=(root) NOPASSWD: /usr/bin/provenum-collect \"\""
	;;
ssh-temporary)
	user=demo
	line=${KEYLINE#*\" } # the plain key, without restrict,command="…"
	rule='demo ALL=(root) NOPASSWD: ALL'
	;;
*)
	echo "unknown MODE $MODE" >&2
	exit 2
	;;
esac
id "$user" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$user"
install -d -m 700 -o "$user" -g "$user" "/home/$user/.ssh"
printf '%s\n' "$line" >"/home/$user/.ssh/authorized_keys"
chown "$user:$user" "/home/$user/.ssh/authorized_keys"
chmod 600 "/home/$user/.ssh/authorized_keys"
printf '%s\n' "$rule" >/etc/sudoers.d/provenum-demo
chmod 440 /etc/sudoers.d/provenum-demo
visudo -cf /etc/sudoers.d/provenum-demo >/dev/null

# A service for the in-use data (procmaps): nginx where it is installed.
# Without systemd it shows as a process, not as a unit.
if command -v nginx >/dev/null 2>&1; then
	nginx
fi

# The Docker host (demo-docker, a privileged container): its own dockerd.
# With cgroup v2 the container's processes first move into a child cgroup,
# so that dockerd may enable the controllers for its containers (as the
# dind script of the Docker project does: moby/moby hack/dind, Apache-2.0).
if command -v dockerd >/dev/null 2>&1; then
	if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
		mkdir -p /sys/fs/cgroup/init
		xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
		sed -e 's/ / +/g' -e 's/^/+/' </sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
	fi
	dockerd >/var/log/dockerd.log 2>&1 &
fi

mkdir -p /run/sshd
exec /usr/sbin/sshd -D -e -o HostKey=/etc/ssh/ssh_host_ed25519_key
