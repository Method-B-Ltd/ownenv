# ownenv architecture

`ownenv` runs isolated Cloud Hypervisor VMs with no network interface. All
egress travels over vsock through a per-session allowlisting HTTP(S) proxy on
the host, and project directories are shared into the guest over `virtiofs`
with host-enforced read-only and hidden path rules.

## Layout

```
src/ownenv/       CLI, config, modules, session lifecycle, egress supervisor, CH backend
guest/            static Rust binary `ownenv-guest` (`agent`, `forward`)
virtiofsd/        patched virtiofsd (`--readonly-path`, `--hidden-path`, `--readonly-name`)
cloud-hypervisor/ pinned upstream Cloud Hypervisor vendor script
cloudhv/          pinned Debian `cloudhv-efi-x86-64` UEFI firmware (`CLOUDHV.fd`)
share/            mitmproxy addons, `ownenv-cache`, `ownenv-proxy`, guest units, modules, templates
```

## VM layout and supervision

Each VM keeps its ephemeral sockets in `$XDG_RUNTIME_DIR/ownenv-ch/<name>/`
(mode `0700`): `vsock` (Cloud Hypervisor hybrid-vsock socket), `api.sock`,
and `fs-*.sock` for `virtiofsd` (VM serial output goes to the unit's systemd
journal). DAC on that directory is the access control boundary for the guest
agent and hybrid-vsock channels.

Persistent state lives in `$XDG_DATA_HOME/ownenv/ch/state/<name>/` (mode
`0700`): `overlay.qcow2` (sparse copy-on-write overlay backed onto a read-only
base image under `$XDG_DATA_HOME/ownenv/ch/base/<key>/base.qcow2`) and
`spec.json` (kept beside the overlay so `reset` and `boot` survive host
reboots).

Sessions run as `ownenv@<project>.service` under `systemd --user`. Cloud
Hypervisor and each `virtiofsd` run in transient user units so teardown reaps
cgroups cleanly. Interactive shells run outside the session unit's cgroup so
closing a terminal does not stop the VM.

## Boot

Guests boot UEFI via `CLOUDHV.fd` (a PVH ELF passed to `--kernel`). Each base
image is a self-booting GPT disk carrying its own bootloader, kernel, and
rootfs, with no NIC attached.

`ownenv build` boots a stock cloud image with a temporary read-only cloud-init
NoCloud seed (`CIDATA`) that installs and starts `ownenv-guest agent`, stages
the selected modules under `/run/ownenv-build/`, runs the template's
`provision.sh` through the same vsock egress proxy sessions use, cleans
instance state, and flattens the overlay into `base.qcow2` alongside a
`base.json` manifest recording the baked build-time modules.

## Modules

Feature modules live under `/usr/share/ownenv/modules/`, `/etc/ownenv/modules/`,
and `$XDG_CONFIG_HOME/ownenv/modules/`. Each module directory provides a
`module.toml` (dependencies, packages, egress allowlists, cacheable hosts,
mounts, VM-local paths, env vars, host services) plus optional provisioning
scripts, NixOS snippets, files, and `about.md`.

Global defaults live in `config.toml` (`default_template` and `modules`);
projects inherit them, adjust them with `+name`/`-name` deltas, or pass an
explicit list. Projects whose build-time modules are a subset of the template's
default base image reuse that image without rebuilding, activating only their
own runtime allowlists, mounts, env vars, and `ABOUT-YOUR-ENVIRONMENT.md`
sections.

## Workspace and persistent mounts

- Workspace roots (`/workspace/<basename>`) are served by patched `virtiofsd`,
  enforcing `readonly`, `hidden`, and `.git` (`--readonly-name`) on the host.
- VM-local directories merge active modules' `local` entries (e.g. `.venv`,
  `node_modules`) with project `local`, bind-mounted from
  `/var/lib/ownenv/local/by-root/<root>/<rel>` inside the VM.
- Persistent state and caches are declared by modules via `[[mounts]]` (shared
  or per-project, with optional symlink-safe host-side `sync_files` and guest
  `binds`), attached over `virtiofs`.
- Read-only references (`/mnt/reference/<basename>`) are attached via
  `virtiofsd --readonly`.

## Guest agent and vsock networking

`ownenv-guest` is a static Rust binary pushed into the guest at session start:

- `ownenv-guest agent` listens on `AF_VSOCK` port 9000 and serves `exec`,
  `exec_stream`, framed `pty` (data, live `SIGWINCH` resize, child exit code),
  `push`, and `pull` over Cloud Hypervisor's `CONNECT <port>\n` hybrid-vsock
  handshake.
- `ownenv-guest forward` listens on guest TCP (`0.0.0.0:8080` for egress plus
  any direct `host_services`) and splices to host vsock ports. It also serves
  `expose` (host -> guest loopback), authenticated by a per-session 16-byte
  secret.
- `ownenv-vsock` is a single-process host asyncio server multiplexing all
  `--forward` and `--expose` sockets for a session.

## Egress, package cache, and reverse proxy

- Egress runs per-session `mitmdump` on loopback with `rawtcp=false`, loading
  `allowlist.py` (fail-closed allowlist, host-local IP blocking, proxied host
  services, TLS passthrough for project hostnames) followed by `cache_route.py`.
- `ownenv-cache` is a hardened loopback Squid (`127.0.0.1:3129`) caching
  anonymous GET/HEAD downloads to hosts generated from packaged and
  `/etc/ownenv/modules` modules into `/var/lib/ownenv-cache/cacheable-hosts`.
  Access is gated by per-user tokens, nftables (UID and listener cgroup v2),
  AppArmor, and a C systemd watchdog.
- `ownenv-proxy` runs per-user `nginx` on UID-derived loopback addresses
  (`127.2.x.y`), with nftables DNAT rewriting the shared front address
  (`127.1.0.1:443`) by connecting socket UID.
- When `/etc/ownenv/session.env` is present, ownenv detects that it is nested
  inside an ownenv guest, chains its egress through the outer session's proxy,
  and skips the local cache.

## Memory management

Every VM boots with `--balloon size=0,free_page_reporting=on,deflate_on_oom=on`.
Passive `free_page_reporting` continuously returns unused guest pages to the
host (Cloud Hypervisor punches holes in the `MAP_SHARED` memfd). Active
ballooning primitives (`set_balloon`, `balloon_stats`) are exposed on
`CloudHypervisor` via `api.sock`, with no automatic host-wide policy yet.
