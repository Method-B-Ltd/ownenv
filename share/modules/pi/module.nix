{ pkgs, ... }:
{
  ownenv.allowUnfreePackages = [ "pi-coding-agent" ];

  environment.systemPackages = [ pkgs.pi-coding-agent ];
}
