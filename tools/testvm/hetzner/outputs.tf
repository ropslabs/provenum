output "ipv4" {
  description = "Public IPv4 per host."
  value       = { for name, s in hcloud_server.host : name => s.ipv4_address }
}

output "ssh" {
  description = "Ready-to-use SSH commands."
  value       = { for name, s in hcloud_server.host : name => "ssh -i ${trimsuffix(var.ssh_public_key_path, ".pub")} dev@${s.ipv4_address}" }
}
