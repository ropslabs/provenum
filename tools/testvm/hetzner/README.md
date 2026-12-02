# Provenum test VMs on Hetzner Cloud

Creates throwaway Debian/Ubuntu VMs with Docker for acceptance tests and benchmarks.
Billed hourly — destroy them when done.

## Setup (once)

1. In the Hetzner Console create a project (e.g. "Provenum") and an API token with
   **Read & Write** (Project → Security → API tokens).
2. `cp terraform.tfvars.example terraform.tfvars` and set `ssh_allowed_cidrs` to your IP
   (`curl -4 ifconfig.me`, then append `/32`).

## Usage

```
export HCLOUD_TOKEN=<token>
terraform init
terraform apply          # ~1 min, then cloud-init needs ~2–3 min for Docker
ssh dev@<ip> 'cloud-init status --wait && docker version --format "{{.Server.Version}}"'
...
terraform destroy        # deletes VMs, firewall and SSH key
```

Works the same with OpenTofu (`tofu` instead of `terraform`).

## Notes

- If `apply` fails with "server type not available", change `location` (nbg1, fsn1, hel1).
- If the SSH key already exists in the project, Hetzner rejects a duplicate — use a separate
  project or remove the existing key there.
- The VM is reachable only from `ssh_allowed_cidrs`. If your home IP changes, update the
  variable and run `terraform apply` again.
