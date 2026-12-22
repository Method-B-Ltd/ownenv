# ownenv package-download cache

Shared loopback Squid (`127.0.0.1:3129`) caching anonymous package downloads
(apt, PyPI, npm, crates.io, Nix; not Docker Hub layers) for all ownenv sessions
and image builds.

## How it works

- Each session's `mitmdump` enforces `allowlist.py` first, then `cache_route.py`
  routes eligible anonymous `GET`/`HEAD` requests to hosts in
  `/var/lib/ownenv-cache/cacheable-hosts` through Squid as plain-HTTP proxy
  requests (`GET https://host/path`). `ownenv-cache-helper sync` generates that
  list from `cacheable_hosts` in packaged (`/usr/share/ownenv/modules`) and
  system (`/etc/ownenv/modules`) modules. Squid originates and verifies upstream
  TLS. Authenticated requests, non-GET/HEAD methods, and unlisted hosts go direct.
- **No silent fallback**: when Squid is down, cacheable downloads return
  `502 ownenv package cache unavailable` and new sessions refuse to start.
  Once Squid recovers, running sessions resume using it on the next request.
- **Watchdog**: `ownenv-cache-watchdog` forks a probe child inside the unit's
  cgroup that pings Squid every 5 s and feeds systemd's `WatchdogSec=20s`.
- **Confinement**: Squid runs as `ownenv-cache` under systemd hardening, an
  AppArmor profile (enabled by default where AppArmor is available), and an
  nftables table (`ownenv_cache`) that restricts Squid's outbound traffic to
  non-local TCP 80/443 and DNS, limits connections to `127.0.0.1:3129` to members
  of the `ownenv` group, and requires the listening socket to belong to
  `ownenv-cache.service`'s cgroup v2 (`Linux >= 5.13`). `ownenv-cache-guard.service`
  restores the table if flushed and stops Squid on failure.
- **Per-user tokens**: `ownenv-cache-helper sync` writes a 64-hex token per
  `ownenv` group member to `/var/lib/ownenv-cache/clients/<uid>` (`0400`).
  `allowlist.py` strips `X-Ownenv-Cache-Token` from guest requests; `cache_route.py`
  injects it only on routed flows.

## Setup

1. **Users**:
   ```sh
   sudo gpasswd -a USER ownenv
   ```
   `ownenv-cache-members.path` watches `/etc/group` and `/etc/passwd` and reloads
   the cache automatically.
2. **Storage cap** (default 2 GB disk / 64 MB RAM): edit
   `/etc/ownenv-cache/storage.conf`, then `sudo systemctl restart ownenv-cache`.
   `sync` verifies the cap fits the filesystem (with 5% overhead + 5% free headroom, capped at 2 GiB).
3. **AppArmor**: enabled by default; toggle with:
   ```sh
   sudo /usr/libexec/ownenv/ownenv-cache-helper apparmor off
   sudo /usr/libexec/ownenv/ownenv-cache-helper apparmor on
   ```
4. **Distro `squid.service`**: on first install, an unmodified distro
   `squid.service` is disabled (`systemctl enable --now squid` re-enables it).

## Usage & site configuration

```sh
ownenv cache status
sudo ownenv cache status                         # includes store size & host-wide hit ratio
sudo /usr/libexec/ownenv/ownenv-cache-helper clear
```

Site overrides (`*.conf` in `/etc/ownenv-cache/conf.d/`, e.g. custom DNS or a
parent cache) are included after `http_access deny all` and validated with
`squid-openssl -k parse` on reload (`sudo systemctl reload ownenv-cache`).
After adding or editing a system module under `/etc/ownenv/modules/`, run
`sudo systemctl reload ownenv-cache` to regenerate `/var/lib/ownenv-cache/cacheable-hosts`.

## Limits

- Cache hits are shared across local users (a user can infer whether another user
  recently fetched a URL).
- A compromised Squid could serve altered responses to unlocked package installs;
  signed metadata (apt) and lockfile hashes still protect clients.
