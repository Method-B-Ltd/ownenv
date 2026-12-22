# Integration tests

What the unit tests (`test/test_*.py`) cannot reach: real VMs, virtiofsd's
rules, egress through mitmproxy, `expose`, and the reverse proxy. Run on a
machine (or VM with nested virtualisation) where breaking things is fine: the
setup installs packages, edits `/etc/hosts`, adds a user, and installs a test CA.

## Setting up

    sudo test/integration/setup-host.sh          # packages, groups, test CA and cert, user bob
    debian/build-deb && sudo dpkg -i dist/*.deb
    sudo test/integration/setup-host.sh          # again: the debs create the `ownenv` group
    test/integration/as-user ownenv setup --system    # once per machine
    test/integration/as-user test/integration/setup-user.sh
    test/integration/as-user ownenv build exposetest  # slim image (python module only)
    test/integration/as-user ownenv build             # the default image

`as-user` runs a command as the test user with their full group list and their
systemd manager's environment. Group changes do not reach an existing login
shell, and ownenv's session units need that manager, which only runs while the
user is logged in -- setup-host.sh enables lingering for it.

## Running

    uv run --no-project --with pytest pytest        # unit tests, no VMs
    sh test/egress-addon.sh                         # the egress addon against a real mitmdump
    sh test/cache-listener-rule.sh                  # the cache's nft listener rule, in the kernel (sudo)

    # a session, with the sandbox rules checked from inside it
    cd ~/exposetest-root
    test/integration/as-user ownenv up exposetest -- bash -c "$(cat test/integration/sandbox-rules.sh)"

`egress-addon.sh`'s passthrough cases need a session left running
(`ownenv up exposetest --keep -- true`) and the reverse proxy up
(`sudo systemctl start ownenv-proxy@$USER`); otherwise they fail rather than
skip, because the names resolve but nothing serves them. With both, all of them
should pass and only the split-hello case skips.

The reverse proxy routes each user's connections to their own back end, so the
same name can be every user's. `sudo systemctl start ownenv-proxy@bob` should
serve bob's `exposetest.test.example.com` (to bob only) and refuse everything
else in his project files, each with a reason in `journalctl -u ownenv-proxy@bob`:
the uncovered name, the non-port, the injection and traversal attempts. The
symlink to /etc/shadow is read as bob, and so is never read at all.

## Inside an ownenv sandbox

Developing ownenv from inside one of its own sandboxes needs nothing extra.
The sandbox has no DNS and no route out but its own session's proxy, and ownenv
notices: /etc/ownenv/session.env, which the outer session writes, makes the
machine an ownenv guest (src/ownenv/nesting.py). Its sessions and builds then
send everything through the outer proxy, so both allowlists apply, inner first,
and use no package cache of their own: the outer session's serves them.

The outer ownenv has to be new enough to write `OWNENV_EGRESS_PROXY` and
`OWNENV_EGRESS_CA` into session.env. Inside an older one, `ownenv up` and
`build` stop and say so; upgrade the outer host and restart its session.

The package cache's own behaviour (hits, the token, Squid failures) cannot be
exercised from inside a sandbox, since a nested ownenv does not use one: test it
on a real host, or against the stand-in Squid in test/egress-addon.sh.

The test user must be in the `ownenv` group (and `kvm`), and ownenv is run
as them, not as root: `ownenv up` and `build` refuse otherwise.
setup-host.sh adds the groups; `as-user` gives the command a fresh group
list, which a shell that predates the change does not have.
