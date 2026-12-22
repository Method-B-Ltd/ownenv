# ownenv

The point of ownenv is to be an isolated environment that works for both humans and AI agents. In recent years, the risks associated with development environments have become increasingly intolerable, whether that's new risks relating to AI or the growth in threats like supply chain attacks (malicious packages etc.). A developer is a high-value target, especially if they also have access to production systems or can be used as a stepping stone towards them. The idea of isolated development environments is not a new one - there are many tools that can be used to DIY them like Podman and Incus and many of us used Vagrant back in the day. I wanted to build a tool that was batteries-included and covered the many facets of containing a workload rather than merely sandboxing it from the rest of the host.

ownenv provides:

- Full-fat VMs that you can safely give guest root to
- Controlled network egress: the VM has no network interface, and all egress travels over vsock through a host-side allowlisting HTTP(S) proxy
- Shared host caching for anonymous package downloads so we behave as good citizens
- Filtered access to select folders on the host filesystem, with per-path read-only and hidden rules (`.git` is always read-only and cannot be created, preventing a guest from planting host-executed git hooks or config)
- Easy host access to shells inside the VM and web services the VM exposes
- Modules as starting points for setting up environments without having to figure out how to get everything to play nicely in the sandbox
- Environments that are persistent by default, but easily reset or rebuilt
- Optional nested virtualisation per project

At runtime, sessions do not require root nor a rootful control daemon: each VM, `virtiofsd`, and egress proxy runs unprivileged as the invoking user. The shared host services (`ownenv-cache` and `ownenv-proxy`) run as unprivileged daemons, using narrow root-owned helpers only to sync nftables rules, tokens, and generated configs. We make extensive use of AppArmor, systemd unit hardening, and nftables to confine those host-side services. We use Cloud Hypervisor for its small attack surface and unprivileged userspace operation. All sandboxing measures are enforced host-side or by the hypervisor.

I have been iterating on this project since September and the first public version was made available in December 2026. This project is not yet intended for mainstream use, but I'd like to invite interested contributors to help test, audit, and improve it.

## Requirements

- Linux `x86_64` with KVM (`/dev/kvm`)
- Ubuntu 26.04 (installed via `.deb` packages)

## Quick start

### 1. Install and set up

Build and install the packages (or install prebuilt `.deb`s):

```sh
debian/build-deb
mitmproxy/build-deb
sudo apt install ./dist/*.deb
```

Once per machine (log out and back in after adding groups):

```sh
ownenv setup --system
sudo gpasswd -a "$USER" ownenv
sudo gpasswd -a "$USER" kvm
```

Once per user:

```sh
ownenv setup
```

Place an Ubuntu 26.04 cloud image at `~/.local/share/ownenv/ch/base/ubuntu-source/base.qcow2`, then build the default base image:

```sh
ownenv build
```

### 2. Initialise a project

```sh
cd /path/to/your/project
ownenv init                           # registers ~/.config/ownenv/projects/<name>.toml
ownenv modules                        # list available feature modules
```

Defaults in `~/.config/ownenv/config.toml` set `default_template` and `modules`. A project inherits those defaults, adjusts them with `+name` / `-name` deltas, or sets an explicit list. Example `~/.config/ownenv/projects/myproj.toml`:

```toml
paths = ["/home/user/src/myproj"]
modules = ["+rust", "+claude"]        # layers onto config.toml defaults
readonly = ["deploy"]
hidden = [".env", "secrets"]
expose = [3000]
# hostnames = { "myproj.test.example.com" = 3000 }  # requires ownenv-proxy certs
memory = "8GiB"
cpu = "4"
disk = "30GiB"
# nested = true                       # expose /dev/kvm inside the VM
```

Start a session and attach a shell:

```sh
ownenv up myproj
```

### 3. Manage the egress allowlist

Enabled modules contribute their own egress hosts automatically. To allow additional hosts:

- Globally: `~/.config/ownenv/egress-allow.list`
- Per project: `~/.config/ownenv/projects/<name>.allow.list`

Use exact hostnames or `*.example.com` (matches `example.com` and its subdomains). Apply changes to a running session without restarting it:

```sh
ownenv reload myproj
ownenv status myproj                  # shows recent egress denials
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the internals.
