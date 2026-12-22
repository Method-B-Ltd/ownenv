{ ... }:
let
  proxy = "http://127.0.0.1:8080";
  noProxy = "localhost,127.0.0.1";
in
{
  virtualisation.docker.enable = true;

  systemd.services.docker.environment = {
    HTTP_PROXY = proxy;
    HTTPS_PROXY = proxy;
    NO_PROXY = noProxy;
  };

  users.users.user.extraGroups = [ "docker" ];
}
