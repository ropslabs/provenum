# Provenum test VMs on Hetzner Cloud

Throwaway VMs for acceptance tests and benchmarks: a server VM and three targets in a private
network. They are billed hourly, so destroy them when done.

| VM | Default | Private address |
|---|---|---|
| `provenum-server` | Debian 12, cx33 (4 vCPU, 8 GB) | 10.42.1.10 |
| `provenum-debian12` | Debian 12, cx23, Docker | 10.42.1.20 |
| `provenum-debian13` | Debian 13, cx23 | 10.42.1.21 |
| `provenum-ubuntu2404-a` | Ubuntu 24.04, cax11 (**arm64**), Docker | 10.42.1.22 |

Every VM has the user `dev` (passwordless sudo, your key). Public interfaces accept only SSH and
ping, and only from `ssh_allowed_cidrs`. The server reaches the targets over SSH, and the targets
reach its API, only over the private network: Hetzner Cloud firewalls do not filter it.
Use an SSH tunnel to reach the API from your machine.

## Setup (once)

1. In the Hetzner Console, create a project (for example "Provenum") and an API token with
   **Read & Write** (Project → Security → API tokens).
2. `cp terraform.tfvars.example terraform.tfvars` and set `ssh_allowed_cidrs` to your IP
   (`curl -4 ifconfig.me`, then append `/32`).

## Usage

```
export HCLOUD_TOKEN=<token>
terraform init
terraform apply          # ~1 min, then cloud-init needs ~2–3 min (Docker)
terraform output         # public and private addresses, SSH commands, an Ansible inventory
ssh dev@<ip> 'cloud-init status --wait'
...
terraform destroy        # deletes VMs, network, firewall and SSH key
```

It works the same with OpenTofu (`tofu` instead of `terraform`). [ACCEPTANCE.md](ACCEPTANCE.md)
lists the M2 acceptance run on these VMs.

## Notes

- If `apply` fails with "server type not available", change `location` (nbg1, fsn1, hel1). Arm64
  (cax) types are not offered everywhere.
- If an image name is unknown (for example `debian-13`), list the images with
  `hcloud image list --type system`, or change `targets`.
- If the SSH key already exists in the project, Hetzner rejects the duplicate. Use a separate
  project or remove the existing key there.
- If your home IP changes, update `ssh_allowed_cidrs` and run `terraform apply` again.
