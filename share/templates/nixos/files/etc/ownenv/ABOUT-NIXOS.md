# This sandbox is NixOS

Read `/etc/ownenv/ABOUT-YOUR-ENVIRONMENT.md` first - the proxy, the absent DNS and
the group rules apply here exactly as they do everywhere else. This file covers
only what is different because the base image is NixOS.

## Installing things: do it in a file, not with a command

There is no `apt`. `nix-env -i` works and you should not use it: it installs into a
profile that dies with this VM, which puts you back to re-deriving the environment
by hand every time the sandbox is replaced.

Instead, edit the project's own configuration:

```nix
# /workspace/<root>/.ownenv/configuration.nix
{ pkgs, ... }:
{
  environment.systemPackages = with pkgs; [
    postgresql
    cowsay
  ];

  services.postgresql.enable = true;
}
```

then apply it:

```sh
sudo nixos-rebuild switch
```

That path is **in the workspace**, which lives on the host. It outlives this VM. A
sandbox that gets thrown away and recreated is one `nixos-rebuild switch` away from
the environment you had, and the file is in the repository where a reviewer can see
what the environment actually is.

If `.ownenv/configuration.nix` does not exist yet, create it - `/etc/nixos` is
already linked to that directory, and ownenv's entry point imports it when it
appears. Check what was found with:

```sh
systemctl status ownenv-nixos-config
```

## What you cannot switch away

`/etc/nixos/configuration.nix` belongs to ownenv and imports two things: its own
`ownenv.nix`, and your `.ownenv/configuration.nix`. That order is deliberate. The
sandbox's own requirements - the vsock forwarder that is this VM's only route off
the machine, the egress proxy's CA, the deliberately empty `resolv.conf` - are
declared in `ownenv.nix`, so a configuration of yours that forgets them does not
remove them. You cannot accidentally rebuild yourself off the network.

You can still *override* them if you mean to, the same as any NixOS option
(`lib.mkForce`). If egress stops working after a switch, that is the first thing to
check.

## Things that will surprise you

- **Nothing is in `/usr/bin`.** `/usr/bin/env` is the only entry. Scripts need
  `#!/usr/bin/env bash`, and a hardcoded `/bin/bash` will not run.
- **`/etc/systemd/system` is read-only**, being a symlink into the store. ownenv's
  units are declared in `ownenv.nix`; a one-off experimental unit goes in
  `/run/systemd/system`, which is writable and outranks `/etc`.
- **`sudo nixos-rebuild switch` fetches from `cache.nixos.org` through the egress
  proxy.** It is allowlisted, so it works, but a large closure is a large download
  over a filtered path - expect it to be slower than it would be on the host.
- **A package that is not in the pinned nixpkgs is not available** by changing a
  version string. The channel here is `nixos-unstable`, but the *image* froze one
  snapshot of it, so the packages you have are current as of when the image was
  built and do not move afterwards. Ask for the image to be rebuilt rather than
  adding a channel - a second channel means a second stdenv in the closure.
- **`nix-shell` and `nix develop` work** and are the right tool for something you
  need once. Reserve `.ownenv/configuration.nix` for what the project genuinely
  needs every time.
