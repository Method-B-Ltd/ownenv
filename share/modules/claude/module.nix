{ lib, pkgs, ... }:
{
  nixpkgs.overlays = lib.optional (builtins.pathExists /etc/nixos/claude-code-manifest.json) (
    _final: prev: {
      claude-code = prev.claude-code.override {
        manifest = lib.importJSON /etc/nixos/claude-code-manifest.json;
      };
    }
  );

  ownenv.allowUnfreePackages = [ "claude-code" ];

  environment.systemPackages = [ pkgs.claude-code ];

  systemd.tmpfiles.rules = [
    "d /home/user/.claude 0755 user user -"
    "L+ /home/user/.claude.json - - - - .claude/.claude.json"
  ];
}
