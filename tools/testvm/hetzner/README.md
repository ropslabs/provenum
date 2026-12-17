# Provenum test VMs on Hetzner Cloud

Throwaway VMs for acceptance tests and benchmarks: a server VM and three targets in a private
network. They are billed hourly, so destroy them when done.

| VM | Default | Private address |
|---|---|---|
| `provenum-server` | Debian 12, cpx32 (4 vCPU, 8 GB) | 10.42.1.10 |
| `provenum-debian12` | Debian 12, cpx22 (2 vCPU, 4 GB), Docker | 10.42.1.20 |
| `provenum-debian13` | Debian 13, cpx22 | 10.42.1.21 |
| `provenum-ubuntu2404-a` | Ubuntu 24.04, cpx22 (x86; cax11 for arm64), Docker | 10.42.1.22 |

All in `hel1` by default. The VMs use Regular Performance types (cpx) because Cost-Optimized
(cx, and the arm64 cax) had no capacity in any location in December 2026. The sizes are the same
as cx33 and cx23. Type and location can be set per VM in `terraform.tfvars` (see
`terraform.tfvars.example`), for example `server_type = "cax11"` for an arm64 target once cax has
capacity. `terraform output placement` shows what was created; note it with every benchmark.

Every VM has the user `dev` (passwordless sudo, the test key `~/.ssh/provenum_testvm`).

**Access through the server (jump host).** Only `provenum-server` accepts SSH from the internet,
from any address (`0.0.0.0/0`, `::/0`), so a changing home IP needs no `apply`. The targets accept
nothing on their public interfaces; they keep their public address for outgoing traffic (packages,
Docker images). You reach them through the server over the private network:

```
terraform output ssh                       # one command per VM; the targets' go through the server
terraform output -raw ansible_inventory    # the same for Ansible (ansible_ssh_common_args)
```

The commands use a `ProxyCommand` rather than `-J`: options given on the command line, such as
`-i`, do not apply to a `-J` jump host, so a key that is not your default would fail there.
`ssh_allowed_cidrs` is optional. If set, those addresses may also reach SSH and ping on every VM,
the targets included, as before. Empty (the default), only the server is reachable.

**SSH hardening.** cloud-init sets on every VM, explicitly rather than relying on image defaults,
in `/etc/ssh/sshd_config.d/00-provenum-hardening.conf` (first value wins, so it overrides image
drop-ins): `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no`
(you log in as `dev` and use sudo), `PubkeyAuthentication yes`, `AuthenticationMethods publickey`.
sshd is restarted only if `sshd -t` accepts the configuration.

The server reaches the targets over SSH, and the targets reach its API, only over the private
network: Hetzner Cloud firewalls do not filter it. Use an SSH tunnel to reach the API from your
machine.

## Setup (once)

1. In the Hetzner Console, create a project (for example "Provenum") and an API token with
   **Read & Write** (Project → Security → API tokens).
2. Create a key used only for these VMs: `ssh-keygen -t ed25519 -f ~/.ssh/provenum_testvm`.
3. `cp terraform.tfvars.example terraform.tfvars`. It must contain the line
   `ssh_public_key_path = "~/.ssh/provenum_testvm.pub"`: the variable has no default, so Terraform
   never falls back to a personal key such as `~/.ssh/id_ed25519.pub`. `ssh_allowed_cidrs` is
   optional (see above).

## Usage

```
export HCLOUD_TOKEN=<token>
terraform init
terraform apply          # ~1 min, then cloud-init needs ~2–3 min (Docker)
terraform output         # addresses, placement, SSH commands, an Ansible inventory
ssh -i ~/.ssh/provenum_testvm dev@<server ip> 'cloud-init status --wait'
...
terraform destroy        # deletes VMs, network, firewall and SSH key
```

### Changing cloud-init replaces every VM

All VMs render `cloud-init.yaml.tftpl` into their `user_data`, and a changed `user_data` makes
Terraform **replace** the server (a new VM: new disk, new host key, data gone). After a change to
the template, a plain `terraform apply` replaces **all** VMs, including the server with its
database. The plan shows it as `must be replaced`.

To replace only one VM, give its address (the key is the VM's name) both to `-replace` and to
`-target`. Check that the plan says `1 to add, 0 to change, 1 to destroy` before you confirm:

```
terraform apply -replace='hcloud_server.machine["provenum-ubuntu2404-a"]' \
  -target='hcloud_server.machine["provenum-ubuntu2404-a"]'
```

The other VMs keep their old `user_data`, so every later untargeted apply would still replace them.
Until you destroy everything, target later changes too. For example, after adding or removing
`ssh_allowed_cidrs`, apply only the firewalls:
`terraform apply -target=hcloud_firewall.jump_host -target=hcloud_firewall.targets`. Here too the
plan must show no server being replaced. `terraform state list` lists the addresses.

It works the same with OpenTofu (`tofu` instead of `terraform`). [ACCEPTANCE.md](ACCEPTANCE.md)
lists the M2 acceptance run on these VMs.

## Notes

- A single target without the server (for example the snapshot host): plan with
  `-target='hcloud_server.machine["<name>"]'`. The `ssh` output then connects to the target's
  public address directly, which needs `ssh_allowed_cidrs`.
- `terraform test` checks the configuration offline with a mock provider (no token, nothing is
  created), also in CI: a single target, the server with a target, targets without a snapshot,
  rejected values, and mixed machines with and without a snapshot, planned, applied and destroyed
  (the test's teardown destroys with a destroy plan, like `terraform destroy`). `validate` alone
  does not evaluate values, so it misses errors such as a function failing for one machine.
- If `apply` fails with "server type not available", change `location` (nbg1, fsn1, hel1) for
  all VMs, or the `location` of that one VM. Arm64 (cax) types are not offered everywhere. All
  three locations are in the network zone eu-central, so VMs in different ones still share the
  private network.
- If a target is not reachable over the private network (no ping from the server), check
  `ip -br a` on it through the Hetzner Console: the private interface (`enp7s0`) must have its
  10.42.1.x address. cloud-init gets only the public interface from Hetzner. On Debian, `hc-utils`
  brings up the private one; on Ubuntu 24.04, whose `hc-utils` no longer does, a netplan file
  from our cloud-init does it (`/etc/netplan/60-provenum-private.yaml`).
- If an image name is unknown (for example `debian-13`), list the images with
  `hcloud image list --type system`, or change `targets`.
- If the SSH key already exists in the project, Hetzner rejects the duplicate. Use a separate
  project or remove the existing key there.
- A changing home IP needs nothing: the server accepts SSH from anywhere (keys only). Only if you
  set `ssh_allowed_cidrs` and your IP changes, update it and apply the firewalls (see "Changing
  cloud-init replaces every VM" for when an untargeted apply would replace VMs).
- On the first connection, compare the server's host key with the fingerprints in its console
  (Hetzner Console, block "BEGIN SSH HOST KEY FINGERPRINTS" from cloud-init). After recreating the
  VMs, remove the old entries: `ssh-keygen -R <server ip>` and `ssh-keygen -R 10.42.1.20` (21, 22).
