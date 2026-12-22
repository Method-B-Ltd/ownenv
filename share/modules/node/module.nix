{ ... }:
{
  systemd.tmpfiles.rules = [
    "d /var/cache/ownenv/pnpm 0755 user user -"
  ];

  environment.etc."npmrc".text = ''
    store-dir=/var/cache/ownenv/pnpm
  '';
}
