variable "server" {
  description = "The Provenum server VM."
  type = object({
    name        = string
    image       = string
    server_type = string
  })
  default = {
    name        = "provenum-server"
    image       = "debian-12"
    server_type = "cx33" # 4 vCPU, 8 GB: room for loadgen with 1,000 hosts
  }
}

variable "targets" {
  description = "Inventoried hosts: name => image, server type (cax* = arm64) and whether to install Docker."
  type = map(object({
    image       = string
    server_type = string
    docker      = bool
  }))
  default = {
    "provenum-debian12"     = { image = "debian-12", server_type = "cx23", docker = true }
    "provenum-debian13"     = { image = "debian-13", server_type = "cx23", docker = false }
    "provenum-ubuntu2404-a" = { image = "ubuntu-24.04", server_type = "cax11", docker = true } # arm64
  }
}

variable "location" {
  description = "Hetzner location (nbg1, fsn1, hel1; all in network zone eu-central). Switch if a server type is not available."
  type        = string
  default     = "nbg1"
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

variable "ssh_public_key_path" {
  description = "Public SSH key used for login."
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "ssh_allowed_cidrs" {
  description = "Source addresses allowed to reach SSH, e.g. [\"203.0.113.7/32\"]. Find yours with: curl -4 ifconfig.me"
  type        = list(string)
}
