# Installing Provenum

Provenum has two packages:

| Package | Where | Contains |
|---|---|---|
| `provenum` | the server (one small machine) | `/usr/bin/provenum` (server and admin CLI), `provenum.service`, `/etc/provenum/server.yaml`, and the collectors for SSH temporary mode in `/usr/lib/provenum/collectors/` (amd64 and arm64, with `SHA256SUMS`) |
| `provenum-collect` | every inventoried host | `/usr/bin/provenum-collect` only: no service, no user, no network access of its own |

Both are built for amd64 and arm64 with `make debs` (into `bin/packages/`, with `SHA256SUMS`).
**arm64 is not tested:** only linux/amd64 is supported and tested
([ADR 0008](adr/0008-arm64-acceptance-in-v0.1.md)).
Supported: Debian 12 and 13, Ubuntu 22.04 and 24.04.

## Server

```sh
sudo apt install ./provenum_<version>_amd64.deb      # creates the system user provenum
sudo provenum init --service-user provenum           # once: database, admin, token, SSH key, master key
sudo systemctl daemon-reload
sudo systemctl enable --now provenum
```

`init` prints where it put the admin password and token (a new `0600` file), and the server's
public SSH key for the hosts. [server.md](server.md) explains the master key (systemd credential
or `/etc/provenum/master.key`), backups, TLS and every setting in `/etc/provenum/server.yaml`.

The server listens on `127.0.0.1:8080`. For another address, configure `tls_cert` and `tls_key`
with a key every browser accepts, such as ECDSA P-256 ([server.md](server.md#tls) shows how to
create one), or `insecure_http: true` behind a TLS proxy. For a port below 1024, add
`AmbientCapabilities=CAP_NET_BIND_SERVICE` and `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` in a
drop-in (`systemctl edit provenum`).

The unit runs as `provenum` with a strict sandbox: read-only system, private `/tmp` and devices,
no capabilities, a system call filter, and writes only to `/var/lib/provenum`.
`systemd-analyze security provenum.service` rates it 1.4 ("OK").

Upgrades restart a running server. Removing or purging the package stops it. It never deletes
the data directory, the master key or the `provenum` user, because they hold the inventory and
the key that opens it.

On your workstation, `provenum login` points the CLI at the server ([server.md](server.md#cli)).

## Hosts

Pick a collection mode per host ([hosts.md](hosts.md#collection-modes)):

- **SSH installed** (recommended): the server connects with its key, which can run only
  `provenum-collect`.
- **Upload**: the host sends its own snapshots; the server never connects.
- **SSH temporary** (evaluation only): nothing installed, but the server key is root on the host.

### With Ansible

The role [`provenum_target`](../deploy/ansible/roles/provenum_target/README.md) needs only
`ansible-core`.

```yaml
# SSH installed mode
- hosts: linux
  become: true
  roles:
    - role: provenum_target
      vars:
        provenum_target_deb: "packages/provenum-collect_<version>_{{ 'arm64' if ansible_architecture == 'aarch64' else 'amd64' }}.deb"
        provenum_target_server_key: "ssh-ed25519 AAAA... provenum"   # the key `provenum init` printed
```

Then add the hosts to the server, with keys checked against your `known_hosts`:

```sh
provenum hosts import --ansible inventory.yml --known-hosts ~/.ssh/known_hosts
provenum scan
```

For upload hosts, create the hosts with `--mode upload` and one ingest token each, then apply the
role with `provenum_target_mode: upload`:

```sh
provenum hosts import --ansible inventory.yml --mode upload
for h in db-01 db-02; do provenum hosts ingest-token "$h" --as-header --output "tokens/$h.header"; done
```

```yaml
    - role: provenum_target
      vars:
        provenum_target_mode: upload
        provenum_target_deb: "packages/provenum-collect_<version>_amd64.deb"
        provenum_target_upload_url: https://provenum.example.org/api/v1/snapshots
        provenum_target_ingest_header: "tokens/{{ inventory_hostname }}.header"
```

Delete the `tokens/` directory afterwards: the tokens are now on the hosts.

### By hand (SSH installed mode)

```sh
sudo apt install ./provenum-collect_<version>_amd64.deb
sudo useradd --system --home-dir /var/lib/provenum-collect --create-home --shell /bin/sh provenum
sudo usermod -p '*' provenum                    # no password, key login only
sudo install -d -m 700 -o provenum -g provenum /var/lib/provenum-collect/.ssh
echo 'restrict,command="sudo /usr/bin/provenum-collect" ssh-ed25519 AAAA... provenum' |
  sudo install -m 600 -o provenum -g provenum /dev/stdin /var/lib/provenum-collect/.ssh/authorized_keys
echo 'provenum ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""' > /tmp/provenum-collect.sudoers
sudo visudo -cf /tmp/provenum-collect.sudoers &&
  sudo install -m 440 -o root -g root /tmp/provenum-collect.sudoers /etc/sudoers.d/provenum-collect
```

The empty `""` in the sudoers rule allows `provenum-collect` only without arguments.
