### Docker

You are in the `docker` group, so plain `docker` and `docker compose` work
without `sudo` (prefer plain `docker` so shell variables and `~/.docker` stay
intact). `dockerd` itself is already configured to pull through the egress proxy
(`/etc/systemd/system/docker.service.d/http-proxy.conf`).

Processes *inside* containers do not inherit your environment, and their
`127.0.0.1` is their own. Pass down:

1. **The proxy address** at the bridge gateway (for default Docker networking,
   `http://172.17.0.1:8080` - check with `ip -4 addr show docker0`).
2. **The CA certificate**: mount or copy `/etc/ssl/certs/ca-certificates.crt`
   and set `SSL_CERT_FILE` (plus `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE`
   as needed).
