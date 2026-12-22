# ownenv's entry point. Owned by ownenv, replaced by `ownenv build`.
#
# The import order is the whole design. ownenv.nix comes from *here*, not from the
# project, so an agent cannot remove the sandbox's own requirements -- the egress
# forwarder, the CA, the absent DNS -- by writing a configuration that forgets
# them. A config that drops them does not win; it is simply imported alongside.
#
# To change the environment, edit the project's own file instead:
#
#     /workspace/<root>/.ownenv/configuration.nix
#     sudo nixos-rebuild switch
#
# That path is in the workspace, which lives on the host, so it outlives this VM.
# A thrown-away sandbox is rebuilt from it rather than reconstructed by hand --
# which is the reason to run a NixOS sandbox at all.
{
  modulesPath,
  lib,
  ...
}:

{
  imports =
    [
      # The disk layout and bootloader of the image this was built from: GPT with
      # an ESP mounted at /boot, a BIOS-boot partition, and GRUB installed both
      # ways (EFI at the removable path, which is what CLOUDHV boots with no
      # NVRAM entries). Imported rather than restated so that every
      # `nixos-rebuild switch` -- ownenv's at build time, and any the agent or
      # user runs later -- keeps the bootloader and the /boot mount matching
      # the disk. A config that drifts from the image here does not fail at
      # switch time; it fails at the next boot, which under CLOUDHV (UEFI only)
      # means a VM that no longer starts.
      #
      # proxmox-image.nix with partitionTableType = "hybrid" is what nixpkgs'
      # proxmoxCloudImageHybrid is built from (proxmox-image-hybrid.nix only sets
      # that option), so this works on channels from before that image existed.
      "${modulesPath}/virtualisation/proxmox-image.nix"

      # The release the image was built from, recorded by provision.sh at build
      # time; see system.stateVersion there.
      ./state-version.nix

      # ownenv's invariants. See the note above before moving this.
      ./ownenv.nix
    ]
    # Selected feature modules staged at build time by `ownenv build`.
    ++ lib.optional (builtins.pathExists ./ownenv-modules.nix)
      ./ownenv-modules.nix
    # The project's own configuration, when it has one. Linked to
    # /workspace/<root>/.ownenv by ownenv-nixos-config.service once the workspace
    # is mounted, so this is absent during the image build and present in a
    # session -- and a dangling link reads as absent, which is what pathExists on
    # an unmounted workspace gives.
    ++ lib.optional (builtins.pathExists /etc/nixos/workspace/configuration.nix)
      /etc/nixos/workspace/configuration.nix;

  proxmox.partitionTableType = "hybrid";

  # The rest of what proxmox-image.nix turns on is for Proxmox, not for this VM.
  #
  # cloud-init: only the build's first boot uses it, to install the agent from
  # ownenv's seed (image._bootstrap_seed); from this switch on the agent is
  # declared in ownenv.nix, and a session attaches no seed. Left on, it would
  # also wait out network-online on every boot of a VM with no network.
  proxmox.cloudInit.enable = false;
  # The VM has no network, and the host enters it through the agent. Off rather
  # than merely unreachable: systemd's ssh generator would otherwise also listen
  # on AF_VSOCK.
  services.openssh.enable = false;
  # Waits on a virtio-serial port CH does not provide.
  services.qemuGuest.enable = lib.mkForce false;
}
