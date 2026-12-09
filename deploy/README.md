# Deployment files

Files used on the Azure VM (Ubuntu 24.04). They contain no secrets; the salt lives only in the VM's config.yaml.

- `genshells.service`: systemd unit; runs the honeypot as the no-shell user `genshell` and binds port 22.
- `genshells-egress.service` and `genshells-egress.sh`: drop every connection the honeypot user starts, except loopback.
- `sshd-runtime.conf`: tmpfiles rule that recreates `/run/sshd` at every boot (the admin sshd failed without it).

The administrative sshd listens on port 62222 with key-only authentication.
