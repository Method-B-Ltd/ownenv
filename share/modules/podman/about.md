### Podman

Rootless `podman` is installed with subordinate uid/gid ranges configured for
`user`. Containers do not inherit your proxy environment; pass the host gateway
proxy and `/etc/ssl/certs/ca-certificates.crt` when containers need egress.
