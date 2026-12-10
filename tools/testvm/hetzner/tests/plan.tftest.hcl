# Offline checks with a mock provider: no token, nothing is created.
# Run: terraform init && terraform test

mock_provider "hcloud" {
  mock_resource "hcloud_network" {
    defaults = { id = "1" }
  }
  mock_resource "hcloud_ssh_key" {
    defaults = { id = "2" }
  }
  mock_resource "hcloud_firewall" {
    defaults = { id = "3" }
  }
  mock_resource "hcloud_server" {
    defaults = { ipv4_address = "198.51.100.5", server_type = "cpx22", location = "hel1" }
  }
}
variables {
  ssh_public_key_path = "tests/testkey.pub"
  ssh_allowed_cidrs   = ["203.0.113.7/32"]
  targets = {
    "provenum-snapshot12" = { image = "debian-12", server_type = "cpx22", docker = false, snapshot = "20260601" }
  }
}
run "snapshot_only" {
  command = apply
  plan_options { target = [hcloud_server.machine["provenum-snapshot12"]] }
  assert {
    condition     = keys(hcloud_server.machine) == ["provenum-snapshot12"]
    error_message = "only the snapshot host"
  }
  assert {
    condition     = output.ssh["provenum-snapshot12"] == "ssh -i tests/testkey dev@198.51.100.5"
    error_message = "direct ssh: ${output.ssh["provenum-snapshot12"]}"
  }
  assert {
    condition     = strcontains(hcloud_server.machine["provenum-snapshot12"].user_data, "snapshot.debian.org/archive/debian/20260601T000000Z")
    error_message = "snapshot sources missing"
  }
  assert {
    condition     = length(hcloud_firewall.targets.rule) == 2
    error_message = "targets firewall rules"
  }
}
run "full" {
  command = apply
  assert {
    condition     = length(hcloud_server.machine) == 2
    error_message = "server and target"
  }
  assert {
    condition     = strcontains(output.ssh["provenum-snapshot12"], "ProxyCommand='ssh -i tests/testkey -W %h:%p dev@198.51.100.5' dev@10.42.1.20")
    error_message = "proxied ssh: ${output.ssh["provenum-snapshot12"]}"
  }
  assert {
    condition     = output.ssh["provenum-server"] == "ssh -i tests/testkey dev@198.51.100.5"
    error_message = "server ssh"
  }
}
run "defaults_no_snapshot" {
  command = apply
  variables {
    ssh_allowed_cidrs = []
    targets = {
      "provenum-debian12" = { image = "debian-12", server_type = "cpx22", docker = true }
    }
  }
  assert {
    condition     = !strcontains(hcloud_server.machine["provenum-debian12"].user_data, "snapshot") && !strcontains(hcloud_server.machine["provenum-server"].user_data, "snapshot")
    error_message = "snapshot content without snapshot"
  }
  assert {
    condition     = strcontains(output.ansible_inventory, "ansible_host=10.42.1.20") && strcontains(output.ansible_inventory, "ProxyCommand")
    error_message = output.ansible_inventory
  }
}
