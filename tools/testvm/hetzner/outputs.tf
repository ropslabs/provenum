output "ipv4" {
  description = "Public IPv4 per VM (SSH from ssh_allowed_cidrs only)."
  value       = { for name, s in hcloud_server.machine : name => s.ipv4_address }
}

output "private_ip" {
  description = "Private address per VM: the server collects from and receives uploads on these."
  value       = { for name, m in local.machines : name => m.private_ip }
}

output "ssh" {
  description = "Ready-to-use SSH commands."
  value       = { for name, s in hcloud_server.machine : name => "ssh -i ${trimsuffix(var.ssh_public_key_path, ".pub")} dev@${s.ipv4_address}" }
}

output "ansible_inventory" {
  description = "INI inventory of the targets: ansible_host is the public address (for the operator), private_ip the one for Provenum."
  value = join("\n", concat(["[targets]"], [
    for name, m in local.machines : "${name} ansible_host=${hcloud_server.machine[name].ipv4_address} ansible_user=dev private_ip=${m.private_ip}"
    if m.role == "target"
  ]))
}

output "placement" {
  description = "Server type and location per VM, as created (for docs/benchmarks.md)."
  value       = { for name, s in hcloud_server.machine : name => "${s.server_type} in ${s.location}" }
}
