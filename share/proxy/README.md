# ownenv shared reverse proxy

Per-user HTTPS reverse proxy (`ownenv-proxy@<user>.service`) so both the user
and a sandboxed agent can reach a project's exposed dev servers at the same
`https://` hostname, while multiple local users can reuse the same hostnames.

```toml
expose = [3000]
hostnames = { "myproj.test.example.com" = 3000 }
```

## How it works

- All hostnames resolve to one shared **front** address (`127.1.0.1` by default).
- Each user runs their own `nginx` bound to a UID-derived **back-end** address
  (`127.2.x.y`) with only `CAP_NET_BIND_SERVICE`, confined by systemd hardening
  (`ProtectSystem=strict`, `InaccessiblePaths=-/home -/root`, `SocketBindAllow=ipv4:tcp:443`)
  and an AppArmor profile (`/etc/apparmor.d/ownenv-proxy`; local overrides go in
  `/etc/apparmor.d/local/ownenv-proxy`, or disable by symlinking into
  `/etc/apparmor.d/disable/ownenv-proxy`).
- An nftables table (`ownenv_proxy`) DNATs `127.1.0.1:443` to the connecting
  socket UID's back-end address and rejects cross-user access and port 80.
  `ownenv-proxy-guard.service` restores the table if flushed and stops all
  instances on failure.
- `ownenv-proxy-helper` (root) reads the user's project files in an unprivileged
  child process, validates names/ports against admin certificates, and generates
  `/run/ownenv-proxy-conf/<user>.conf`.

## Setup

Install `ownenv-proxy`.

1. **Certificates**: place certs/keys in `/etc/ownenv/proxy/certs` (root-only)
   and list them in `/etc/ownenv/proxy.toml`. Renewals require
   `systemctl restart 'ownenv-proxy@*'`.
   Note: systemd passes certificates as credentials readable by each user's
   instance, so use dedicated testing certificates rather than production keys.
2. **DNS**: point the hostnames at `127.1.0.1` (DNS or `/etc/hosts`).
3. **Users**: `sudo gpasswd -a USER ownenv` (then log in again; polkit allows
   members to start/stop/reload their own instance).

HTTPS only (port 443). On first install, an unmodified distro `nginx.service` is
disabled (`systemctl enable --now nginx` re-enables it).

## Usage & limits

- Starting a session with `hostnames` automatically starts/reloads the user's
  proxy; after manual config edits, run `systemctl reload ownenv-proxy@$USER`.
- Reads project files from `~/.config/ownenv/projects` (custom `XDG_CONFIG_HOME`
  not supported yet).
- Routing matches the connecting socket's UID, so rootful Docker containers and
  `sudo` commands are refused.
- Avoid wildcard allowlist entries covering your test domain; a project's own
  `hostnames` are already permitted and passed through without allowlist entries.
