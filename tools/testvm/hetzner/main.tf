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
  # The server and the targets, with their fixed private addresses.
  machines = merge(
    { (var.server.name) = merge(var.server, { docker = false, snapshot = null, private_ip = cidrhost(var.subnet_cidr, 10), role = "server" }) },
    { for i, name in sort(keys(var.targets)) : name => merge(var.targets[name], {
      name       = name
      private_ip = cidrhost(var.subnet_cidr, 20 + i)
      role       = "target"
    }) },
  )
}

resource "hcloud_ssh_key" "this" {
  name       = "provenum-testvm"
  public_key = local.ssh_public_key
}

# Public interfaces. The server is the jump host: SSH from anywhere (keys
# only, see cloud-init). The targets accept nothing on their public
# interfaces: they are reached over the private network, through the
# server. ssh_allowed_cidrs, if set, may also reach SSH and ping on every VM.
# Hetzner Cloud firewalls do not filter the private network, and outgoing
# traffic (packages, Docker images) stays allowed.
resource "hcloud_firewall" "jump_host" {
  name = "provenum-testvm-jump-host"

  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  dynamic "rule" {
    for_each = length(var.ssh_allowed_cidrs) > 0 ? [1] : []
    content {
      direction  = "in"
      protocol   = "icmp"
      source_ips = var.ssh_allowed_cidrs
    }
  }
}

# With no inbound rule, a Hetzner firewall drops all inbound traffic.
resource "hcloud_firewall" "targets" {
  name = "provenum-testvm-targets"

  dynamic "rule" {
    for_each = length(var.ssh_allowed_cidrs) > 0 ? ["tcp", "icmp"] : []
    content {
      direction  = "in"
      protocol   = rule.value
      port       = rule.value == "tcp" ? "22" : null
      source_ips = var.ssh_allowed_cidrs
    }
  }
}

resource "hcloud_network" "this" {
  name     = "provenum-testvm"
  ip_range = var.network_cidr
}

resource "hcloud_network_subnet" "this" {
  network_id   = hcloud_network.this.id
  type         = "cloud"
  network_zone = var.network_zone
  ip_range     = var.subnet_cidr
}

resource "hcloud_server" "machine" {
  for_each = local.machines

  name         = each.key
  server_type  = each.value.server_type
  image        = each.value.image
  location     = coalesce(each.value.location, var.location)
  ssh_keys     = [hcloud_ssh_key.this.id]
  firewall_ids = [each.value.role == "server" ? hcloud_firewall.jump_host.id : hcloud_firewall.targets.id]

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    ssh_public_key = local.ssh_public_key
    docker         = each.value.docker
    snapshot       = each.value.snapshot == null ? "" : each.value.snapshot
  })

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  network {
    network_id = hcloud_network.this.id
    ip         = each.value.private_ip
  }

  labels = {
    project = "provenum"
    purpose = "testvm"
    role    = each.value.role
  }

  depends_on = [hcloud_network_subnet.this]
}
