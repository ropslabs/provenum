variable "hosts" {
  description = "Test hosts to create: name => image. Add more entries for M2 SSH tests."
  type = map(object({
    image = string
  }))
  default = {
    "provenum-debian12" = { image = "debian-12" }
    # "provenum-ubuntu2404" = { image = "ubuntu-24.04" }
  }
}

variable "server_type" {
  description = "Hetzner server type. cx23 = 2 vCPU, 4 GB RAM, 40 GB. cx33 = 8 GB for heavier container tests."
  type        = string
  default     = "cx23"
}

variable "location" {
  description = "Hetzner location (nbg1, fsn1, hel1). CX types have limited availability — switch if apply fails."
  type        = string
  default     = "nbg1"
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
