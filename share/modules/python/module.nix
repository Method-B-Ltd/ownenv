{ ... }:
{
  systemd.tmpfiles.rules = [
    "d /var/cache/ownenv/uv 0755 user user -"
  ];
}
