# ownenv patched virtiofsd

Patched `virtiofsd` adding host-enforced path rules (`--readonly-path`,
`--hidden-path`, `--readonly-name`) for ownenv's default `virtiofs` workspace driver.

## Layout

```
patches/UPSTREAM_COMMIT    pinned upstream virtiofsd commit
patches/0001-*.patch       ownenv patch
vendor.sh                  reconstructs vendor/virtiofsd from upstream + patch
vendor/virtiofsd/          gitignored patched checkout
```

Build:

```sh
sudo apt install -y libcap-ng-dev libseccomp-dev
./vendor.sh
(cd vendor/virtiofsd && cargo build --release)
```

`OWNENV_VIRTIOFSD` overrides the binary path. A stock distro `virtiofsd` is never
used because it lacks path rule support.

To update the patch after editing `vendor/virtiofsd`:

```sh
cd vendor/virtiofsd
{ git diff; git diff --no-index /dev/null src/passthrough/rules.rs; } \
    > ../../patches/0001-ownenv-readonly-and-hidden-paths.patch
```

## Added options

Implemented in `src/passthrough/rules.rs` (`PassthroughFsRules` wrapping `PassthroughFs`):

- `--readonly-path <PATH>` - readable, refuses writes/creates/renames/unlinks with `EROFS`
- `--hidden-path <PATH>` - omitted from `readdir`, `ENOENT` on lookup
- `--readonly-name <NAME>` - read-only at any depth (e.g. `.git`)

Paths are resolved by reading `/proc/self/fd/<fd>` for the inode's `O_PATH`
descriptor (stripping `cfg.root_dir` under `--sandbox=none`).

## Hardlinks across a rule boundary

Rules are path-based, so hardlinking a file across different rule scopes grants
access under the laxest name. Because virtiofsd caches `InodeData` by
`(dev, ino, mnt_id)` and keeps the `O_PATH` fd from the first lookup, hardlinked
files resolve to whichever path was looked up first. Do not hardlink files across
rule boundaries.
