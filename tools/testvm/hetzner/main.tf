terraform {
  required_version = ">= 1.5"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.50"
    }
  }
}

# Token comes from the environment variable HCLOUD_TOKEN.
provider "hcloud" {}

locals {
  ssh_public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "hcloud_ssh_key" "this" {
  name       = "provenum-testvm"
  public_key = local.ssh_public_key
}

resource "hcloud_firewall" "ssh_only" {
  name = "provenum-testvm-ssh"

  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = var.ssh_allowed_cidrs
  }

  rule {
    direction  = "in"
    protocol   = "icmp"
    source_ips = var.ssh_allowed_cidrs
  }
}

resource "hcloud_server" "host" {
  for_each = var.hosts

  name         = each.key
  server_type  = var.server_type
  image        = each.value.image
  location     = var.location
  ssh_keys     = [hcloud_ssh_key.this.id]
  firewall_ids = [hcloud_firewall.ssh_only.id]

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    ssh_public_key = local.ssh_public_key
  })

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  labels = {
    project = "provenum"
    purpose = "testvm"
  }
}
