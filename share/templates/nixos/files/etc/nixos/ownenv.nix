# Declarative ownenv invariants for NixOS sandboxes.
# Session-specific settings arrive via /etc/ownenv/session.env and
# /etc/ownenv/module.env; the host pushes an up-to-date ownenv-guest binary
# to /usr/local/lib/ownenv/ownenv-guest each session.
# Feature-module packages and options are imported via /etc/nixos/ownenv-modules.nix.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  proxy = "http://127.0.0.1:8080";
  noProxy = "localhost,127.0.0.1";
  guestLib = "/usr/local/lib/ownenv";
  guestBin = "${guestLib}/ownenv-guest";
  caBundle = "/etc/ssl/certs/ca-bundle.crt";

  # Static prebuilt ownenv-guest copied by `ownenv build` as a cold-start fallback.
  ownenvGuestBootstrap = pkgs.runCommandLocal "ownenv-guest-bootstrap" { } ''
    install -Dm755 ${./ownenv-guest} $out/bin/ownenv-guest
  '';
in
{
  options.ownenv.allowUnfreePackages = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    default = [ ];
    description = "Unfree package names allowed by enabled ownenv modules.";
  };

  config = {
    networking.proxy.default = proxy;
    networking.proxy.noProxy = noProxy;
    security.pki.certificateFiles = [ /etc/ownenv/ca.crt ];

    # Limit parallel fetches over the single vsock/mitmproxy tunnel.
    nix.settings.http-connections = 5;

    environment.variables = {
      # networking.proxy.* only exports lowercase http_proxy/https_proxy/no_proxy;
      # match Ubuntu/Debian/Fedora by also exporting the uppercase variants.
      HTTP_PROXY = proxy;
      HTTPS_PROXY = proxy;
      NO_PROXY = noProxy;
      SSL_CERT_FILE = caBundle;
      GIT_SSL_CAINFO = caBundle;
    };

    # Source per-session runtime module environment variables pushed by session.prepare.
    environment.extraInit = ''
      if [ -r /etc/ownenv/module.env ]; then
        . /etc/ownenv/module.env
      fi
    '';

    networking = {
      useDHCP = false;
      dhcpcd.enable = false;
      useHostResolvConf = false;
      firewall.enable = false;
      resolvconf.enable = false;
    };
    services.resolved.enable = false;

    environment.etc."resolv.conf".text = ''
      # ownenv: this VM has no network interface and no DNS.
      # All egress goes through the proxy at ${proxy}, which resolves names on the host.
      # "Could not resolve host" means the tool is ignoring HTTP_PROXY/HTTPS_PROXY.
    '';

    systemd.services.ownenv-ch-agent = {
      description = "ownenv guest agent (Cloud Hypervisor backend)";
      after = [ "multi-user.target" ];
      wants = [ "multi-user.target" ];
      wantedBy = [ "multi-user.target" ];
      # Interactive session shells run inside this unit's cgroup, so
      # nixos-rebuild switch must never restart it out from under the user.
      restartIfChanged = false;
      environment.PATH = lib.mkForce "/run/wrappers/bin:/run/current-system/sw/bin";
      serviceConfig = {
        ExecStart = "${guestBin} agent";
        Restart = "always";
        RestartSec = 1;
        User = "root";
        NoNewPrivileges = false;
      };
    };

    systemd.services.ownenv-egress = {
      description = "ownenv egress forwarder (guest TCP -> host vsock)";
      restartIfChanged = false;
      serviceConfig = {
        Type = "exec";
        EnvironmentFile = "/etc/ownenv/session.env";
        ExecStart =
          "${guestBin} forward"
          + " --listen-host \${OWNENV_LISTEN_HOST}"
          + " --listen-port \${OWNENV_LISTEN_PORT}"
          + " --vsock-port \${OWNENV_VSOCK_PORT}"
          + " $OWNENV_FORWARD_ARGS";
        Restart = "on-failure";
        RestartSec = 1;

        DynamicUser = true;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        RestrictAddressFamilies = "AF_INET AF_INET6 AF_VSOCK";
        SystemCallFilter = "@system-service";
        MemoryDenyWriteExecute = true;
      };
    };

    systemd.services.ownenv-local-dirs = {
      description = "ownenv VM-local directories (.venv, node_modules, ...)";
      path = [
        pkgs.bash
        pkgs.coreutils
        pkgs.util-linux
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        EnvironmentFile = "/etc/ownenv/session.env";
        ExecStart = "${guestLib}/local-dirs.sh";
      };
    };

    # Link the first workspace root's `.ownenv/` directory into `/etc/nixos/workspace`.
    systemd.services.ownenv-nixos-config = {
      description = "ownenv: link the workspace's NixOS config into /etc/nixos";
      after = [ "ownenv-local-dirs.service" ];
      wantedBy = [ "ownenv-local-dirs.service" ];
      path = [ pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        EnvironmentFile = "/etc/ownenv/session.env";
      };
      script = ''
        root=''${OWNENV_MOUNT_NAMES%%:*}
        if [ -z "$root" ]; then
          echo "no workspace roots; nothing to link"
          exit 0
        fi
        target="''${OWNENV_WORKSPACE:-/workspace}/$root/.ownenv"
        ln -sfn "$target" /etc/nixos/workspace
        if [ -e /etc/nixos/workspace/configuration.nix ]; then
          echo "using $target/configuration.nix"
        else
          echo "no $target/configuration.nix; create one and run: sudo nixos-rebuild switch"
        fi
      '';
    };

    boot.kernelModules = [
      "virtiofs"
    ];

    networking.hostName = lib.mkForce "";

    users.users.user = {
      isNormalUser = true;
      uid = 1000;
      autoSubUidGidRange = true;
      group = "user";
      home = "/home/user";
      description = "ownenv sandbox user";
      extraGroups = [
        "wheel"
        "kvm"
      ];
    };
    users.groups.user.gid = 1000;

    security.sudo = {
      enable = true;
      extraRules = [
        {
          users = [ "user" ];
          commands = [
            {
              command = "ALL";
              options = [ "NOPASSWD" ];
            }
          ];
        }
      ];
      extraConfig = ''
        Defaults env_keep += "NIX_PATH NIX_SSL_CERT_FILE SSL_CERT_FILE"
        Defaults env_keep += "http_proxy https_proxy no_proxy"
        Defaults env_keep += "HTTP_PROXY HTTPS_PROXY NO_PROXY"
      '';
    };

    nixpkgs.config.allowUnfreePredicate =
      pkg: builtins.elem (lib.getName pkg) config.ownenv.allowUnfreePackages;

    environment.systemPackages = with pkgs; [
      git
      curl
    ];

    systemd.tmpfiles.rules = [
      # Copy bootstrap binary only if absent, preserving host-pushed updates.
      "C ${guestBin} 0755 root root - ${ownenvGuestBootstrap}/bin/ownenv-guest"
      "d /var/cache/ownenv 0755 root root -"
    ];
  };
}
