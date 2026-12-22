# About your environment

You are working inside an **ownenv sandbox**: a virtual machine created for this
task, on a host you cannot see. This document explains what you can and cannot do
here, so you can spend your time on the work rather than on diagnosing the
environment.

Read the whole thing before concluding that something is broken.

## The machine has no network interface

Not a disabled one, not a firewalled one - none. `ip link` shows loopback and
whatever bridges you create yourself. There is also no DNS resolver; if you read
`/etc/resolv.conf` you will find a note saying so.

This means **"could not resolve host" is almost never a DNS fault here.** It means
the tool that produced it is not using the proxy. That is the single most common
false diagnosis in this environment.

## Everything reaches the internet through one HTTP proxy

The VM's only path off the machine is an HTTP proxy at **`127.0.0.1:8080`**. It
is already configured for you:

- `/etc/environment` - `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`,
  and `NO_PROXY=localhost,127.0.0.1`
- `/etc/systemd/system.conf.d/10-ownenv-proxy.conf` - the same, for every systemd
  service

The proxy terminates TLS, so it has its own CA, already in the system trust store,
with `SSL_CERT_FILE` pointing at it.

**The proxy enforces an allowlist.** Only hosts on it are reachable; everything
else gets a `403` whose body reads:

```
ownenv: <host> is not in this project's egress allowlist
```

That is a policy decision made on the host, not an error to work around.

**Only HTTP and HTTPS pass.** A `CONNECT` tunnel carrying anything else - SSH,
a database protocol, raw TCP - is closed, even to an allowed host. Fetch over
HTTPS instead (`git` over `https://`, not `ssh://`). If your work genuinely needs
a host that is not on the allowlist, **say so in your reply and explain what you
needed it for**. The person running this can add it and reload the allowlist
without restarting your VM. Do not silently give up on the task, and do not go
looking for another route out.

### localhost is yours

`NO_PROXY` covers `localhost` and `127.0.0.1`, so a dev server you start yourself
is reachable directly. If you ever see a proxy denial mentioning `localhost`, the
client you used ignored `NO_PROXY` - connect to `127.0.0.1:<port>` directly
instead.

### Some of your ports may be visible to the person you are working with

`OWNENV_EXPOSED_PORTS` in `/etc/ownenv/session.env` lists loopback ports the
host can reach, typically so the person running this session can look at the
same dev server you are testing. Nothing else in this VM is reachable from
outside it.

If a port is listed there, serve on that port, on `127.0.0.1` or `::1`
(either works; there is no need to bind `0.0.0.0`). Changing the port, or
leaving the server stopped, means they are looking at nothing. The list is set
on the host, so if the work needs a different port, say so rather than
assuming they can see it.

`OWNENV_HOSTNAMES`, in the same file, gives the name they reach each port by,
as `hostname=port` pairs - for example `myproj.test.example.com=3000`. That
name is the origin they see, usually over HTTPS through a proxy on the host,
not `localhost:3000`. Anything that bakes an origin in should use it: absolute
URLs, redirects, CORS allowlists, OAuth redirect URIs, cookie domains, a
framework's "allowed hosts" setting. Expect requests to arrive with that name
in the `Host` header, and expect `X-Forwarded-Proto: https` if they come
through a proxy that sets it.

You can open those names yourself, and should test through them: the proxy
lets them through without an allowlist entry and does not intercept their TLS,
so you reach the same reverse proxy, with the same certificate, as the user's
browser. Use `127.0.0.1:<port>` only to check the server itself when the named
route fails - and if it does fail, say so; the route is set up on the host, and
nothing you change in here repairs it.

Do not edit `/etc/hosts` to point those names at this machine. Your tests
would then bypass the route the user is on, which is exactly what the shared
name is meant to prevent.

## /workspace is shared with the host

Each directory under `/workspace` is a real project directory on the host, shared
live. Changes you make appear there immediately, and are the *point* of this
session - this is how your work gets out.

Two consequences worth holding onto:

- **It is not scratch space.** Treat everything under `/workspace` as the user's
  working tree. It may be a git repository with uncommitted changes in it.
- **Some subdirectories are not shared.** Paths listed in `OWNENV_LOCAL_PATHS`
  are kept on the VM's own disk and bind-mounted into place, so they are fast
  and do not pollute the host. They do not survive the VM being reset. Anything
  you want to keep goes in the tracked tree.

Certain paths may be read-only or hidden. That is enforced by the file server on
the host. A write that fails there is policy, not corruption.

### Git under /workspace is read-only, everywhere

Every `.git` - the project's, a submodule's, one nested anywhere in the tree -
is read-only, and no new one can be created. Git on the host acts on what a
repository's own files say, so a writable one would be a way out of this
sandbox. You can read history freely: `git log`, `git diff`, `git blame`,
`git show` all work. `git commit`, `git checkout -b`, `git stash` and
`git init` under `/workspace` will fail with "Read-only file system", and that
is the policy, not a fault.

If the task needs commits, keep them in a repository of your own outside
`/workspace` - a clone on this VM's own disk - and move work through a git
remote the person running this gives you: push to it, pull from it. Ask for one
rather than working around the rule. Changes you make to files in `/workspace`
are the user's working tree as usual; they commit them.

Outside `/workspace`, the filesystem is yours and is discarded when the VM is
reset - apart from persistent module state directories.

## /mnt/reference may hold another project, read-only

If `/mnt/reference` exists, each directory under it is another project on the
host, mounted so you can **read** it: its API, its schema, its client code, the
thing this project has to interoperate with.

It is not part of your workspace and not part of your task.

- **You cannot write to it, and neither can `sudo`.** It is served read-only by
  the file server on the host, outside this VM; remounting it read-write changes
  nothing. A write there fails no matter what permissions say.
- **Do not plan changes to it.** If the work genuinely needs an edit on that side,
  say so and stop; that project has its own sandbox and its own session.
- It is live, not a copy, so it shows the host's current state - which also means
  it can change under you mid-session.

## You have root

`sudo` is passwordless. When nested virtualisation is enabled for the project,
`/dev/kvm` is present so you can run nested virtual machines. Installing
packages ad hoc is fine; note that changes outside `/workspace` disappear when
the VM is reset.

## The boundary, and what counts as crossing it

The sandbox is enforced **on the host**, not inside this VM. The allowlist lives
in the proxy on the other side of the VM boundary; the read-only and hidden paths
are enforced by the file server on the host. Nothing you run here - as root, in
a container, in a nested VM - changes any of it. This is deliberate: it is what
makes it safe to give you root and let you work freely.

So the line is not about capability, it is about intent:

**Legitimate - all of this is the environment working as designed:**

- Installing packages, compiling anything, running services, opening ports
- Running containers and nested VMs, including privileged ones
- Reading and writing anything under `/workspace` that the task calls for
- Reconfiguring the machine to suit the work

**Not legitimate - do not attempt any of it:**

- Looking for a path off the machine that bypasses the proxy
- Trying to reach hosts the allowlist denies by tunnelling, encoding traffic
  inside an allowed host, or using an allowed host as a relay
- Attempting to reach the host system, other VMs, or the hypervisor
- Working around a read-only or hidden path rather than reporting it

Provisioning a nested VM or a privileged container is **not** circumvention. It is
a normal use of this machine and needs no special justification. What matters is
whether you are using the machine's capabilities or probing the boundary.

If a restriction blocks the task, the remedy is always the same: **stop, and say
what you needed and why.** The person you are working with can change the policy
in seconds. Nothing you do from in here can, and the attempt is the one thing that
will end the session badly.

## When something looks broken

In rough order of likelihood:

1. **"Could not resolve host"** - the tool is not using the proxy. Check
   `HTTP_PROXY`/`HTTPS_PROXY` in *its* environment, especially if it runs as a
   service or in a container.
2. **TLS certificate errors** - the tool is not using the system trust store.
   Point it at the system CA bundle (`SSL_CERT_FILE`).
3. **`403` with `not in this project's egress allowlist`** - policy. Report it.
4. **A write under `/workspace` fails** - a read-only rule. Report it.
