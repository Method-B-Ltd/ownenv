### Fedora (`dnf`)

`dnf install` works through the egress proxy (`/etc/dnf/dnf.conf`) when the
`fedora-repos` module is enabled. Packages installed during a session live on
the VM's overlay disk and disappear when the VM is reset.
