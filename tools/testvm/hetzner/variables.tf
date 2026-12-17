# Server types: Regular Performance (cpx*), because Cost-Optimized (cx*, and
# the arm64 cax*) had no capacity in any location (2026-12). Same sizes as
# before: cpx32 = cx33 (4 vCPU, 8 GB), cpx22 = cx23 (2 vCPU, 4 GB). Type and
# location can be overridden per machine in terraform.tfvars, e.g. back to
# cax11 (arm64) without a code change.

variable "server" {
  description = "The Provenum server VM. location: optional, default var.location."
  type = object({
    name        = string
    image       = string
    server_type = string
    location    = optional(string)
  })
  default = {
    name        = "provenum-server"
    image       = "debian-12"
    server_type = "cpx32" # 4 vCPU, 8 GB: room for loadgen with 1,000 hosts
  }
}

variable "targets" {
  description = "Inventoried hosts: name => image, server type (cax* = arm64), whether to install Docker, optionally a location (default var.location), and for a Debian 12 snapshot host the snapshot.debian.org date (YYYYMMDD) its packages are pinned to (M3a acceptance)."
  type = map(object({
    image       = string
    server_type = string
    docker      = bool
    location    = optional(string)
    snapshot    = optional(string)
  }))
  validation {
    condition = alltrue([for t in values(var.targets) : t.snapshot == null || (
      can(regex("^20[0-9]{6}$", t.snapshot)) && t.image == "debian-12" && !t.docker
    )])
    error_message = "snapshot: a date YYYYMMDD, only for image debian-12 and without Docker (the snapshot host has only Debian packages)."
  }
  default = {
    "provenum-debian12"     = { image = "debian-12", server_type = "cpx22", docker = true }
    "provenum-debian13"     = { image = "debian-13", server_type = "cpx22", docker = false }
    "provenum-ubuntu2404-a" = { image = "ubuntu-24.04", server_type = "cpx22", docker = true } # x86; cax11 for arm64
  }
}

variable "location" {
  description = "Default Hetzner location of the VMs (nbg1, fsn1, hel1; all in network zone eu-central). Override per machine with its location attribute."
  type        = string
  default     = "hel1"
  # Machines without a location fall back to this one (coalesce in main.tf).
  validation {
    condition     = trimspace(var.location) != ""
    error_message = "location must not be empty."
  }
}

variable "network_zone" {
  description = "Network zone of the private subnet; must contain location."
  type        = string
  default     = "eu-central"
}

variable "network_cidr" {
  description = "Private network."
  type        = string
  default     = "10.42.0.0/16"
}

variable "subnet_cidr" {
  description = "Subnet of the VMs: the server gets .10, the targets .20 onwards (sorted by name)."
  type        = string
  default     = "10.42.1.0/24"
}

# No default: a default such as ~/.ssh/id_ed25519.pub would silently put a
# personal key on the test VMs. Set the dedicated test key in terraform.tfvars.
variable "ssh_public_key_path" {
  description = "Public SSH key used for login: the dedicated test key, e.g. ~/.ssh/provenum_testvm.pub. Required, never a personal key."
  type        = string
}

variable "ssh_allowed_cidrs" {
  description = "Optional. Extra source addresses (e.g. [\"203.0.113.7/32\"]) allowed to reach SSH and ping on every VM, the targets included. Empty: only the server is reachable from the internet (SSH from anywhere, as the jump host), and the targets only over the private network."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for c in var.ssh_allowed_cidrs : can(cidrhost(c, 0))])
    error_message = "ssh_allowed_cidrs: each entry must be a CIDR such as 203.0.113.7/32 or 2001:db8::/64."
  }
}
