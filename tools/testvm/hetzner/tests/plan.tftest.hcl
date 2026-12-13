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
  # cloud-init's packages module runs with the snapshot pin in place and
  # refuses the downgrade; the prepare script installs these packages.
  assert {
    condition     = !strcontains(hcloud_server.machine["provenum-snapshot12"].user_data, "package_update:") && strcontains(hcloud_server.machine["provenum-snapshot12"].user_data, "ca-certificates curl sudo rsync time ")
    error_message = "snapshot host: base packages must come from the prepare script, not the packages module"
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
    condition     = strcontains(hcloud_server.machine["provenum-debian12"].user_data, "package_update: true") && strcontains(hcloud_server.machine["provenum-server"].user_data, "  - time")
    error_message = "VMs without a snapshot install the base packages with cloud-init"
  }
  assert {
    condition     = strcontains(output.ansible_inventory, "ansible_host=10.42.1.20") && strcontains(output.ansible_inventory, "ProxyCommand")
    error_message = output.ansible_inventory
  }
}

# An empty or malformed snapshot date is rejected, not treated as "none".
run "snapshot_validation" {
  command = plan
  variables {
    targets = {
      "provenum-snapshot12" = { image = "debian-12", server_type = "cpx22", docker = false, snapshot = "" }
    }
  }
  expect_failures = [var.targets]
}

run "location_validation" {
  command = plan
  variables {
    location = ""
  }
  expect_failures = [var.location]
}

# Mixed machines: the server and a normal target (no snapshot) next to the
# snapshot host. Every VM without a snapshot must render its user_data
# (a coalesce(snapshot, "") once failed there: coalesce skips "" too).
# These runs come last: the test's teardown destroys this state with a
# destroy plan, which evaluates the same configuration as terraform destroy.
run "mixed_plan" {
  command = plan
  variables {
    targets = {
      "provenum-debian12"   = { image = "debian-12", server_type = "cpx22", docker = true }
      "provenum-snapshot12" = { image = "debian-12", server_type = "cpx22", docker = false, snapshot = "20260601" }
    }
  }
  assert {
    condition     = toset(keys(hcloud_server.machine)) == toset(["provenum-server", "provenum-debian12", "provenum-snapshot12"])
    error_message = "server and both targets"
  }
  assert {
    condition     = strcontains(hcloud_server.machine["provenum-snapshot12"].user_data, "snapshot.debian.org/archive/debian/20260601T000000Z")
    error_message = "snapshot host without snapshot sources"
  }
  assert {
    condition = alltrue([for n in ["provenum-server", "provenum-debian12"] :
    !strcontains(hcloud_server.machine[n].user_data, "snapshot")])
    error_message = "snapshot content on a VM without snapshot"
  }
}

run "mixed_apply" {
  command = apply
  variables {
    targets = {
      "provenum-debian12"   = { image = "debian-12", server_type = "cpx22", docker = true }
      "provenum-snapshot12" = { image = "debian-12", server_type = "cpx22", docker = false, snapshot = "20260601" }
    }
  }
  assert {
    condition     = length(hcloud_server.machine) == 3 && length(output.ssh) == 3
    error_message = "three VMs with SSH commands"
  }
  assert {
    condition     = strcontains(output.ssh["provenum-snapshot12"], "ProxyCommand=") && strcontains(output.ssh["provenum-debian12"], "ProxyCommand=")
    error_message = "targets go through the server"
  }
}
