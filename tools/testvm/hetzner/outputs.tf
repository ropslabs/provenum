output "ipv4" {
  description = "Public IPv4 per VM. Only the server's accepts SSH (unless ssh_allowed_cidrs is set); the targets use theirs for outgoing traffic."
  value       = { for name, s in hcloud_server.machine : name => s.ipv4_address }
}

output "private_ip" {
  description = "Private address per VM: the server collects from and receives uploads on these."
  value       = { for name, m in local.machines : name => m.private_ip }
}

locals {
  ssh_key_file = pathexpand(trimsuffix(var.ssh_public_key_path, ".pub"))
  jump         = "dev@${hcloud_server.machine[var.server.name].ipv4_address}"
  # A ProxyCommand rather than -J: options given with -J (such as -i) do not
  # apply to the jump host, so a key that is not the default would fail there.
  proxy_command = "ssh -i ${local.ssh_key_file} -W %h:%p ${local.jump}"
}

output "ssh" {
  description = "Ready-to-use SSH commands: the server directly, the targets through it (private network)."
  value = { for name, m in local.machines : name => (
    m.role == "server"
    ? "ssh -i ${local.ssh_key_file} ${local.jump}"
    : "ssh -i ${local.ssh_key_file} -o ProxyCommand='${local.proxy_command}' dev@${m.private_ip}"
  ) }
}

output "ansible_inventory" {
  description = "INI inventory of the targets, reached through the server: ansible_host is the private address."
  value = join("\n", concat(["[targets]"], [
    for name, m in local.machines : join(" ", [
      name,
      "ansible_host=${m.private_ip}",
      "ansible_user=dev",
      "ansible_ssh_private_key_file=${local.ssh_key_file}",
      "ansible_ssh_common_args='-o ProxyCommand=\"${local.proxy_command}\"'",
      "private_ip=${m.private_ip}",
    ])
    if m.role == "target"
  ]))
}

output "placement" {
  description = "Server type and location per VM, as created (for docs/benchmarks.md)."
  value       = { for name, s in hcloud_server.machine : name => "${s.server_type} in ${s.location}" }
}
