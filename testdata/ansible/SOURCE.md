# Ansible inventory fixtures

Hand-written, not recorded: `inventory.ini` and `inventory.yml` describe the same inventory in
both formats, built from the syntax shown in the Ansible inventory guide
(https://docs.ansible.com/ansible/latest/inventory_guide/intro_inventory.html, read 2026-12-03):
host ranges (`web[01:03]`, `db-[a:b]`), `host:port`, inline host variables, `[group:vars]`,
`[group:children]`, the legacy `ansible_ssh_host`, comments with `#` and `;`, and variable
precedence across `all`, parent and child groups. Names use `example.com`, addresses the
documentation range 192.0.2.0/24.
