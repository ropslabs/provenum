# The outputs cover the VMs in this plan or state. A plan with -target for a
# single target (e.g. the snapshot host) has no server: such a target is then
# reached directly on its public address, which needs ssh_allowed_cidrs.

output "ipv4" {
  description = "Public IPv4 per VM. Only the server's accepts SSH (unless ssh_allowed_cidrs is set); the targets use theirs for outgoing traffic."
  value       = { for name, s in hcloud_server.machine : name => s.ipv4_address }
}

output "private_ip" {
  description = "Private address per VM: the server collects from and receives uploads on these."
  value       = { for name, s in hcloud_server.machine : name => local.machines[name].private_ip }
}

locals {
  ssh_key_file = pathexpand(trimsuffix(var.ssh_public_key_path, ".pub"))
  has_server   = contains(keys(hcloud_server.machine), var.server.name)
  jump         = local.has_server ? "dev@${hcloud_server.machine[var.server.name].ipv4_address}" : null
  # A ProxyCommand rather than -J: options given with -J (such as -i) do not
  # apply to the jump host, so a key that is not the default would fail there.
  proxy_command = local.has_server ? "ssh -i ${local.ssh_key_file} -W %h:%p ${local.jump}" : null
  # How each VM is reached: the server and, without a server, the targets
  # directly; otherwise the targets through the server on the private network.
  direct = { for name, s in hcloud_server.machine : name => local.machines[name].role == "server" || !local.has_server }
}

output "ssh" {
  description = "Ready-to-use SSH commands: the server directly, the targets through it (private network), or directly when there is no server."
  value = { for name, s in hcloud_server.machine : name => (
    local.direct[name]
    ? "ssh -i ${local.ssh_key_file} dev@${s.ipv4_address}"
    : "ssh -i ${local.ssh_key_file} -o ProxyCommand='${local.proxy_command}' dev@${local.machines[name].private_ip}"
  ) }
}

output "ansible_inventory" {
  description = "INI inventory of the targets, reached through the server (ansible_host is the private address), or directly when there is no server."
  value = join("\n", concat(["[targets]"], [
    for name, s in hcloud_server.machine : join(" ", concat(
      [
        name,
        "ansible_host=${local.direct[name] ? s.ipv4_address : local.machines[name].private_ip}",
        "ansible_user=dev",
        "ansible_ssh_private_key_file=${local.ssh_key_file}",
      ],
      local.direct[name] ? [] : ["ansible_ssh_common_args='-o ProxyCommand=\"${local.proxy_command}\"'"],
      ["private_ip=${local.machines[name].private_ip}"],
    ))
    if local.machines[name].role == "target"
  ]))
}

output "placement" {
  description = "Server type and location per VM, as created (for docs/benchmarks.md)."
  value       = { for name, s in hcloud_server.machine : name => "${s.server_type} in ${s.location}" }
}
