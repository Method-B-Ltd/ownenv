### Arch Linux (`pacman`)

`sudo pacman -Syu <pkg>` works through the egress proxy (via
`/etc/pacman.d/mirrorlist` and proxy environment preservation in
`/etc/sudoers.d/90-ownenv`) when the `arch-repos` module is enabled; prefer
`-Syu` over `-S` on older base images because rolling mirrors drop superseded
package versions. Packages installed during a session live on the VM's overlay
disk and disappear when the VM is reset.
