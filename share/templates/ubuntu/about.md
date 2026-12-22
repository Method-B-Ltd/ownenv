### Ubuntu (`apt`)

`apt-get install` works through the egress proxy (`/etc/apt/apt.conf.d/01ownenv-proxy`)
when the `ubuntu-repos` module is enabled. Packages installed during a session
live on the VM's overlay disk and disappear when the VM is reset.
