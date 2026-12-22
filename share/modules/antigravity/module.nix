{ pkgs, ... }:
let
  # /usr/local/bin/agy is installed by provision.nixos.sh so it stays writable
  # outside the Nix store without duplicating the binary.
  agyShim = pkgs.runCommandLocal "agy-shim" { } ''
    mkdir -p $out/bin
    ln -s /usr/local/bin/agy $out/bin/agy
  '';
in
{
  programs.nix-ld.enable = true;

  environment.systemPackages = [ agyShim ];
}
