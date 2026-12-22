# Ansible role `provenum_target`

Prepares a Debian or Ubuntu host for [Provenum](../../../../docs/install.md) collection. It needs
only `ansible-core`, no collections.

- **SSH installed mode** (`provenum_target_mode: ssh-installed`, the default): installs
  `provenum-collect`, creates the system user `provenum-collect` (home `/var/lib/provenum-collect`,
  no password), and lets the server's key run exactly `sudo /usr/bin/provenum-collect`:
  `restrict,command="sudo /usr/bin/provenum-collect"` in `authorized_keys`, and the sudoers rule
  `provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""` (no arguments; checked with
  `visudo -cf` before it is installed). `authorized_keys` holds the server's key alone: a second
  Provenum server set up on the same host replaces the first.
  Before it changes anything, the role stops if a user `provenum_target_user` exists with another
  home, or if the home belongs to another user. So it never takes over the Provenum server's own
  user `provenum` (home `/var/lib/provenum`) when a server inventories its own machine, nor a host
  set up before 2026-12-22 with the user `provenum`: Provenum keeps collecting from such a host
  with its stored user; run the role on it with `provenum_target_user: provenum`.
- **Upload** (`provenum_target_mode: upload`): installs `provenum-collect`, the host's ingest token
  as `/etc/provenum/ingest.header` (`0600`) and a systemd timer that uploads a snapshot every
  `provenum_target_upload_interval`.

```yaml
- hosts: linux
  become: true
  roles:
    - role: provenum_target
      vars:
        provenum_target_deb: "packages/provenum-collect_0.1.0_{{ 'arm64' if ansible_architecture == 'aarch64' else 'amd64' }}.deb"
        provenum_target_server_key: "ssh-ed25519 AAAAC3Nza... provenum"   # as `provenum init` prints it
```

| Variable | Default | Meaning |
|---|---|---|
| `provenum_target_mode` | `ssh-installed` | `ssh-installed` or `upload` |
| `provenum_target_deb` | `""` | `provenum-collect` .deb on the controller for the host's architecture; empty: install `provenum-collect` from a configured apt repository |
| `provenum_target_user` | `provenum-collect` | SSH user of the server (ssh-installed); never `provenum`, the Provenum server's own user, except on hosts set up with it before 2026-12-22 |
| `provenum_target_home` | `/var/lib/provenum-collect` | Its home, holding `.ssh/authorized_keys` |
| `provenum_target_server_key` | `""` | The server's public key (ssh-installed), without options |
| `provenum_target_upload_url` | `""` | `https://<server>/api/v1/snapshots` (upload) |
| `provenum_target_ingest_header` | `""` | File on the controller from `provenum hosts ingest-token NAME --as-header --output FILE` (upload) |
| `provenum_target_upload_interval` | `15min` | Upload interval (upload) |
| `provenum_target_ca_file` | `""` | CA certificate on the controller for a server with a private certificate (upload); empty: the system's CAs |

The role is tested in `test/integration` (`make integration`): applied twice to a Debian 12
container (the second run must change nothing). The server then collects over SSH, and the test
checks that the key can run nothing else: no other command, no PTY, no forwarding, and no sudo
arguments. `TestServerAndCollectorOnOneHost` applies it on a host that runs the Provenum server:
with `provenum_target_user: provenum` it stops and changes nothing; with the default the server
scans its own machine, and its user, home and data stay as they were.
