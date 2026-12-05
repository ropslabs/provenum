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
    { (var.server.name) = merge(var.server, { docker = false, private_ip = cidrhost(var.subnet_cidr, 10), role = "server" }) },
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

# Public interfaces: SSH and ping from the operator only. Hetzner Cloud
# firewalls do not filter the private network, so the server reaches the
# targets' SSH (and they reach its API) only there.
resource "hcloud_firewall" "operator_only" {
  name = "provenum-testvm-operator"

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
  firewall_ids = [hcloud_firewall.operator_only.id]

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    ssh_public_key = local.ssh_public_key
    docker         = each.value.docker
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
