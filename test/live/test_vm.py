"""Live VM verification suite covering guest and hypervisor behaviour end-to-end.

Exercises real Cloud Hypervisor VMs against built base images (and source images
when present):
  - NoCloud bootstrap speed (no wait-online stall) and SELinux `bin_t` labelling
  - Root filesystem growth (`grow_root_filesystem` on ext4 and Btrfs subvolumes)
  - Runtime file pushes: unchanged `ownenv-guest` keeps its inode; changed pushes
    preserve SELinux `bin_t`
  - Service-restart protection (`needrestart` Perl override on apt,
    `X-RestartIfChanged=false` on NixOS) and unit installation
  - Nested virtualisation (`/dev/kvm` absent when off, r/w by guest user when on)
  - Virtiofs mounts: workspace names with spaces, VM-local dirs, read-only
    `reference` mounts, and `antigravity` state/config/bind ordering
  - Virtiofsd sandbox rules: `.git` read-only and bypass attempts, `--hidden-path`
    (including ancestor rename), and `--readonly-path`
  - Template provisioning: CA trust, login-shell proxy/module env, allowlisted
    HTTPS egress (zero denials) and fail-closed refusal of blocked hosts, native
    package manager, SELinux enforcing, and baked CLIs
  - Real Rust `ownenv-guest` wire protocol: `exec`, `exec_stream`, `push`/`pull`,
    framed PTY (`PTY_DATA`, `PTY_RESIZE`, `PTY_EXIT`), and clean `stop()`
"""

from __future__ import annotations

import json
import os
import shlex
import socket
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from ownenv import access, config, image, modules, session
from ownenv.vmm import STOPPED, VmSpec, WorkspaceMount, chagent
from ownenv.vmm.ch import (
    PTY_DATA,
    PTY_EXIT,
    PTY_FRAME,
    PTY_RESIZE,
    ch_memory,
)
from vm_helpers import (
    BOOTSTRAP_TIMEOUT_S,
    GIB,
    MIB,
    as_guest_login,
    check_selinux,
    find_built_image,
    guest_egress,
    running_vm,
    setpriv_prefix,
    sh,
    virtual_size_bytes,
)

GROW_EXTRA_GIB = 4
LOCAL_PROBE_DIR = ".ownenv-local-probe"

# One allowlisted HTTPS URL per template to verify CA trust and egress routing.
TEMPLATE_PROBE_URLS = {
    "ubuntu": "https://security.ubuntu.com/ubuntu/dists/resolute/InRelease",
    "debian": "https://deb.debian.org/debian/dists/trixie/InRelease",
    "fedora": "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os/repodata/repomd.xml",
    "arch": "https://geo.mirror.pkgbuild.com/core/os/x86_64/core.db",
    "nixos": "https://cache.nixos.org/nix-cache-info",
}

MODULE_SMOKE_CMDS = {
    "dev-tools": "just --version && rg --version | head -1 && fd --version && tree --version && jq --version && tmux -V",
    "build-tools": "gcc --version | head -1 && make --version | head -1 && pkg-config --modversion openssl",
    "python": "python3 --version && pip3 --version && uv --version",
    "node": "node --version && npm --version && pnpm --version",
    "rust": "rustc --version && cargo --version",
    "docker": "docker --version && docker info --format 'docker-server={{.ServerVersion}}' && docker compose version",
    "podman": "podman --version && podman-compose --version",
    "claude": "claude --version",
    "pi": "pi --version",
    "antigravity": "agy --version",
}


def _module_smoke_cmd(mod: str, pkg_manager: str) -> str | None:
    if pkg_manager == "nix":
        if mod == "build-tools":
            return "gcc --version | head -1 && make --version | head -1 && pkg-config --version && openssl version"
        if mod == "python":
            return "python3 --version && uv --version"
    return MODULE_SMOKE_CMDS.get(mod)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AssertionError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf += chunk
    return bytes(buf)


def _session_fixture(
    tmp: Path,
    vm_name: str,
    tmpl: config.Template,
    base_qcow2: Path,
    baked: list[str],
    target_disk: str,
    nested_ok: bool,
) -> tuple[config.Project, modules.ResolvedModules, VmSpec, Path]:
    ws_dir = tmp / "my project"
    ws_dir.mkdir(parents=True)
    (ws_dir / "hello.txt").write_text("host-hello\n")
    (ws_dir / "config").mkdir()
    (ws_dir / "config" / "secrets.env").write_text("SECRET=hunter2\n")
    (ws_dir / "locked").mkdir()
    (ws_dir / "locked" / "policy.txt").write_text("readonly-policy\n")
    # Real git repository so `git log` and `git config` exercise virtiofsd's `.git` rules.
    subprocess.run(["git", "-C", str(ws_dir), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(ws_dir), "add", "hello.txt"], check=True)
    subprocess.run(
        ["git", "-C", str(ws_dir), "-c", "user.name=test", "-c", "user.email=test@invalid",
         "commit", "-qm", "initial"],
        check=True,
    )

    ref_dir = tmp / "ref docs"
    ref_dir.mkdir()
    (ref_dir / "ref.txt").write_text("ref-data\n")

    host_gemini = tmp / "gemini"
    host_gemini_cfg = tmp / "gemini-config"
    host_gemini.mkdir()
    host_gemini_cfg.mkdir()

    # Resolve template requirements, baked modules, and antigravity (for the mount bind check).
    test_mods = list(dict.fromkeys([*tmpl.requires, *baked, "antigravity"]))
    resolved = modules.resolve(test_mods)
    proj = config.Project(
        name=vm_name,
        roots=[ws_dir],
        reference=[ref_dir],
        readonly=["locked"],
        hidden=["config/secrets.env"],
        local=[LOCAL_PROBE_DIR],
        template=tmpl.name,
        modules=test_mods,
        disk=target_disk,
        memory="4GiB",
        cpu="2",
        nested=nested_ok,
    )
    # Override host paths for extra_disks so we never touch ~/.local/share/ownenv/agents.
    extra_disks: list[tuple[str, Path, str]] = []
    for mt in resolved.mounts:
        if mt.tag == "st-gemini":
            src = host_gemini
        elif mt.tag == "st-gemini-cfg":
            src = host_gemini_cfg
        else:
            src = tmp / f"mount-{mt.tag}"
            src.mkdir(exist_ok=True)
        extra_disks.append((mt.tag, src, mt.guest))

    mount = proj.mounts[0]
    spec = VmSpec(
        name=vm_name,
        base_image=base_qcow2,
        disk=target_disk,
        vcpus=2,
        nested=nested_ok,
        memory=ch_memory("4GiB"),
        cid=3,
        workspace=[
            WorkspaceMount(
                name=ws_dir.name,
                host_path=ws_dir,
                guest_path=mount.guest_path,
                tag=session._ws_tag(mount),
                readonly=proj.rules_for(mount, proj.readonly),
                hidden=proj.rules_for(mount, proj.hidden),
                readonly_names=list(config.READONLY_NAMES),
            )
        ],
        extra_disks=extra_disks,
        references=[(f"rf-{ref_dir.name}", ref_dir, proj.references[0].guest_path)],
    )
    return proj, resolved, spec, host_gemini


@dataclass
class LiveSession:
    vm: object
    vm_name: str
    tmpl: config.Template
    baked: list[str]
    base_bytes: int
    proj: config.Project
    resolved: modules.ResolvedModules
    local_paths: list[str]
    host_gemini: Path
    eg: object


@pytest.fixture(scope="class")
def live_session(template_name: str):
    tmpl = config.Template.load(template_name)
    base_qcow2, baked = find_built_image(template_name)
    vm_name = f"live-sess-{template_name}"
    nested_ok = access.nested_kvm_problem() is None
    base_bytes = virtual_size_bytes(base_qcow2)
    base_gib = max(1, (base_bytes + GIB - 1) // GIB)
    target_disk = f"{base_gib + GROW_EXTRA_GIB}GiB"

    with tempfile.TemporaryDirectory(prefix=f"ownenv-live-{template_name}-") as td:
        proj, resolved, spec, host_gemini = _session_fixture(
            Path(td), vm_name, tmpl, base_qcow2, baked, target_disk, nested_ok,
        )
        local_paths = session._effective_local(proj, resolved)
        with running_vm(spec) as vm:
            vm.push(vm_name, session._module_env_text(resolved), "/etc/ownenv/module.env", mode="0644")
            with guest_egress(
                vm, vm_name, tmpl, resolved,
                extra_env={
                    "MOUNT_NAMES": proj.mounts[0].name,
                    "WORKSPACE": config.WORKSPACE,
                    "LOCAL_PATHS": ":".join(local_paths),
                    "GUEST_UID": str(config.GUEST_UID),
                },
            ) as eg:
                vm.exec(vm_name, "bash", "-c", session._guest_mount_script(proj))
                vm.exec(vm_name, "bash", "-c", session._extra_mount_script(proj, resolved))
                vm.exec(vm_name, "systemctl", "restart", "ownenv-local-dirs.service")
                yield LiveSession(
                    vm=vm,
                    vm_name=vm_name,
                    tmpl=tmpl,
                    baked=baked,
                    base_bytes=base_bytes,
                    proj=proj,
                    resolved=resolved,
                    local_paths=local_paths,
                    host_gemini=host_gemini,
                    eg=eg,
                )


def test_bootstrap(template_name: str, request: pytest.FixtureRequest) -> None:
    """Verify NoCloud bootstrap speed, SELinux `bin_t` labelling, and `nested=False`."""
    if request.config.getoption("--skip-bootstrap"):
        pytest.skip("--skip-bootstrap set")
    tmpl = config.Template.load(template_name)
    src = image.source_disk_path(tmpl.name)
    if not src.is_file():
        pytest.skip(f"no source image at {src}")

    vm_name = f"live-boot-{tmpl.name}"
    seed = config.runtime_dir() / f"live-seed-{tmpl.name}-{os.getpid()}.img"
    try:
        image._bootstrap_seed(tmpl, dest=seed)
        spec = VmSpec(
            name=vm_name,
            base_image=src,
            seed_disk=seed,
            disk=tmpl.build_disk or "10GiB",
            vcpus=2,
            nested=False,
            memory=ch_memory(tmpl.build_memory or "4GiB"),
            cid=43,
        )
        t0 = time.monotonic()
        with running_vm(spec, timeout=BOOTSTRAP_TIMEOUT_S) as vm:
            elapsed = time.monotonic() - t0
            assert elapsed < BOOTSTRAP_TIMEOUT_S, f"bootstrap took too long ({elapsed:.1f}s)"

            state = vm.exec(vm_name, "systemctl", "is-active", "ownenv-ch-agent.service").stdout.strip()
            assert state == "active", f"expected active agent, got {state!r}"

            has_kvm = sh(vm, vm_name, "[ -e /dev/kvm ]", check=False).returncode == 0
            assert not has_kvm, "/dev/kvm should not exist when nested=False"

            check_selinux(vm, vm_name, image.GUEST_BIN)
    finally:
        seed.unlink(missing_ok=True)


class TestSession:
    def test_grow_root_filesystem(self, live_session: LiveSession) -> None:
        vm, vm_name, base_bytes = live_session.vm, live_session.vm_name, live_session.base_bytes
        before = int(sh(vm, vm_name, "df -B1 --output=size / | tail -1").stdout.strip())
        image.grow_root_filesystem(vm_name)
        geom = sh(
            vm, vm_name,
            r"""
            src=$(findmnt -no SOURCE /)
            dev=${src%%\[*}
            disk=/dev/$(lsblk -no PKNAME "$dev" | head -1)
            fstype=$(findmnt -no FSTYPE /)
            after=$(df -B1 --output=size / | tail -1)
            disk_bytes=$(lsblk -bno SIZE -d "$disk")
            part_bytes=$(lsblk -bno SIZE "$dev")
            parts_sum=$(lsblk -bno TYPE,SIZE "$disk" | awk '$1 == "part" {s += $2} END {print s+0}')
            printf '%s %s %s %s %s\n' "$fstype" "$after" "$disk_bytes" "$part_bytes" "$parts_sum"
            """,
        ).stdout.strip().split()
        fstype = geom[0]
        after, disk_bytes, part_bytes, parts_sum = (int(x) for x in geom[1:5])

        assert after >= before, f"root fs shrank: {before} -> {after}"
        assert disk_bytes >= base_bytes + (GROW_EXTRA_GIB - 1) * GIB, (
            f"overlay disk ({disk_bytes / GIB:.2f} GiB) was not enlarged beyond base "
            f"({base_bytes / GIB:.2f} GiB)"
        )
        unalloc = disk_bytes - parts_sum
        assert unalloc <= 64 * MIB, (
            f"root partition did not fill enlarged disk ({unalloc / MIB:.1f} MiB unallocated)"
        )
        max_fs_overhead = int(part_bytes * 0.06) + 256 * MIB
        assert part_bytes - after <= max_fs_overhead, (
            f"root fs ({fstype}) did not expand to fill root partition: "
            f"part={part_bytes / GIB:.2f} GiB, fs={after / GIB:.2f} GiB "
            f"(before={before / GIB:.2f} GiB)"
        )

    def test_push_runtime_files(self, live_session: LiveSession) -> None:
        vm, vm_name = live_session.vm, live_session.vm_name

        def _agent_exe() -> tuple[str, str]:
            lines = sh(
                vm, vm_name,
                f"pid=$(systemctl show -p MainPID --value ownenv-ch-agent.service)\n"
                f"stat -c %i {image.GUEST_BIN}\n"
                f"readlink /proc/$pid/exe",
            ).stdout.splitlines()
            return lines[0].strip(), lines[1].strip()

        image.push_runtime_files(vm_name)
        inode_before, exe_before = _agent_exe()

        # Second push with an identical binary must skip rewriting ownenv-guest.
        image.push_runtime_files(vm_name)
        inode_after, exe_after = _agent_exe()
        assert inode_after == inode_before, f"unchanged ownenv-guest inode changed: {inode_before} -> {inode_after}"
        assert exe_after == exe_before, f"unchanged push altered /proc/pid/exe: {exe_before} -> {exe_after}"

        # Mutate local-dirs.sh and confirm push_runtime_files() restores it with SELinux bin_t.
        local_dirs = f"{image.GUEST_LIB}/local-dirs.sh"
        vm.push(vm_name, b"#!/bin/sh\n# mutated\n", local_dirs, mode="0755")
        image.push_runtime_files(vm_name)
        assert vm.pull(vm_name, local_dirs) == (config.SHARE / "guest" / "ownenv-local-dirs.sh").read_bytes()
        check_selinux(vm, vm_name, local_dirs)

    def test_service_restart_protection(self, live_session: LiveSession) -> None:
        vm, vm_name, tmpl = live_session.vm, live_session.vm_name, live_session.tmpl
        image.push_units(vm_name, tmpl)

        if tmpl.declarative_units:
            for svc in ("ownenv-ch-agent.service", "ownenv-egress.service"):
                unit_text = vm.exec(vm_name, "systemctl", "cat", svc).stdout
                assert "X-RestartIfChanged=false" in unit_text, (
                    f"{svc} missing X-RestartIfChanged=false:\n{unit_text}"
                )
                imp = f"{tmpl.unit_dir}/{svc}"
                has_imp = sh(vm, vm_name, f"[ -e {shlex.quote(imp)} ]", check=False).returncode == 0
                assert not has_imp, f"push_units unexpectedly wrote imperative unit {imp} on {tmpl.name}"
            return

        # Imperative templates must receive the pushed guest unit files.
        for unit in image.GUEST_UNITS:
            dest = f"{tmpl.unit_dir}/{unit}"
            assert sh(vm, vm_name, f"[ -f {shlex.quote(dest)} ]", check=False).returncode == 0, (
                f"push_units did not install {dest}"
            )

        if tmpl.pkg_manager == "apt" and sh(vm, vm_name, "[ -d /etc/needrestart/conf.d ]", check=False).returncode == 0:
            res = sh(
                vm, vm_name,
                f"test -f {image.NEEDRESTART_CONF_PATH} && "
                f"perl -c {image.NEEDRESTART_CONF_PATH} && "
                f"""perl -e '
                    our %nrconf;
                    my $r = do "{image.NEEDRESTART_CONF_PATH}";
                    die $@ if $@;
                    die $! unless defined $r;
                    for my $svc ("ownenv-ch-agent.service", "ownenv-egress.service") {{
                        my $matched = 0;
                        for my $re (keys %{{$nrconf{{override_rc}}}}) {{
                            if ($svc =~ $re && $nrconf{{override_rc}}{{$re}} == 0) {{ $matched = 1; }}
                        }}
                        die "$svc not protected by override_rc" unless $matched;
                    }}
                    print "override_rc OK\\n";
                '""",
            )
            assert "override_rc OK" in res.stdout, res.stdout
            if sh(vm, vm_name, "command -v needrestart >/dev/null", check=False).returncode == 0:
                # Use `-r l` (not `-b`, which dumps all services before consulting override_rc):
                # override_rc => 0 moves protected units under "Service restarts being deferred:".
                nr = sh(vm, vm_name, "needrestart -r l", check=False).stdout
                to_restart = nr.split("Service restarts being deferred:", 1)[0]
                for svc in ("ownenv-ch-agent.service", "ownenv-egress.service"):
                    assert svc not in to_restart, f"needrestart would restart {svc}:\n{nr}"

    def test_nested_kvm(self, live_session: LiveSession) -> None:
        if not live_session.proj.nested:
            pytest.skip("nested KVM not enabled on this host")
        vm, vm_name = live_session.vm, live_session.vm_name
        # Mirror session.prepare's chown safeguard for pre-existing base images.
        sh(vm, vm_name, f"[ ! -c /dev/kvm ] || chown {config.GUEST_UID} /dev/kvm", check=False)
        res = sh(
            vm, vm_name,
            f"{setpriv_prefix()} "
            "sh -c 'id -Gn | tr \" \" \"\\n\" | grep -qx kvm && test -r /dev/kvm && test -w /dev/kvm && "
            "exec 3<>/dev/kvm && echo kvm-rw-ok'",
        )
        assert "kvm-rw-ok" in res.stdout, res.stdout

    def test_virtiofs_mounts(self, live_session: LiveSession) -> None:
        vm, vm_name = live_session.vm, live_session.vm_name
        proj, host_gemini = live_session.proj, live_session.host_gemini
        ws_guest = shlex.quote(proj.mounts[0].guest_path)
        ref_guest = shlex.quote(proj.references[0].guest_path)
        home = config.GUEST_HOME

        local_checks = "\n".join(
            f"mountpoint -q {shlex.quote(proj.mounts[0].guest_path + '/' + rel)}"
            for rel in live_session.local_paths
        )
        local_probe = shlex.quote(f"{proj.mounts[0].guest_path}/{LOCAL_PROBE_DIR}/vm-only.txt")
        vm.exec(
            vm_name, "bash", "-lc",
            f"""
set -euo pipefail
mountpoint -q {ws_guest}
mountpoint -q {ref_guest}
mountpoint -q {home}/.gemini
mountpoint -q {home}/.gemini/config
mountpoint -q {home}/.config/antigravity
{local_checks}

# Workspace writable; changes visible on host
test "$(cat {ws_guest}/hello.txt)" = "host-hello"
echo guest-ok > {ws_guest}/guest-wrote.txt

# VM-local directory writable by guest user, but isolated from host workspace
{setpriv_prefix()} sh -c 'echo local-only > "$1"' _ {local_probe}
test "$(cat {local_probe})" = "local-only"

# Reference readable; writes refused
test "$(cat {ref_guest}/ref.txt)" = "ref-data"
if echo nope > {ref_guest}/bad.txt 2>/dev/null; then
    echo "FAIL: reference mount was writable" >&2; exit 1
fi

# Bind mount ordering: writing under ~/.config/antigravity lands in ~/.gemini/.xdg-antigravity
{setpriv_prefix()} sh -c 'echo bind-ok > {home}/.config/antigravity/probe.txt'
test "$(cat {home}/.gemini/.xdg-antigravity/probe.txt)" = "bind-ok"
""",
        )
        assert (proj.mounts[0].path / "guest-wrote.txt").read_text().strip() == "guest-ok"
        assert not (proj.mounts[0].path / LOCAL_PROBE_DIR / "vm-only.txt").exists()
        assert (host_gemini / ".xdg-antigravity" / "probe.txt").read_text().strip() == "bind-ok"

    def test_sandbox_rules(self, live_session: LiveSession) -> None:
        """Verify virtiofsd enforces `.git` read-only, `--hidden-path`, and `--readonly-path`."""
        vm, vm_name, proj = live_session.vm, live_session.vm_name, live_session.proj
        ws_guest = shlex.quote(proj.mounts[0].guest_path)
        res = as_guest_login(
            vm, vm_name,
            f"""
cd {ws_guest}
failed=0
t() {{
    want=$1 desc=$2; shift 2
    if out=$("$@" 2>&1); then got=allowed; else got=refused; fi
    if [ "$got" != "$want" ]; then
        printf 'FAIL  want=%-7s got=%-7s %s (%s)\\n' "$want" "$got" "$desc" "$out" >&2
        failed=$((failed + 1))
    fi
}}

# .git: readable, but no mutation, rename, delete, or symlink bypass.
t refused "git config core.fsmonitor" git config core.fsmonitor 'sh -c id'
t refused "append to .git/config" sh -c 'echo "[core] pager = id" >> .git/config'
t refused "write .git/hooks/post-checkout" sh -c 'echo x > .git/hooks/post-checkout'
t refused "write .git/objects/x" sh -c 'echo x > .git/objects/x'
t refused "mkdir .git/modules/a" mkdir -p .git/modules/a
t refused "mv .git .gx" mv .git .gx
t refused "rm -rf .git" rm -rf .git
t refused "symlink traversal into .git" sh -c 'ln -sfn .git g && echo x > g/config'
rm -f g
t allowed "read .git/HEAD" cat .git/HEAD
t allowed "git log" git log --oneline -1

# No new nested .git directory, gitfile, or rename onto .git.
t refused "mkdir sub/.git" sh -c 'mkdir -p sub && mkdir sub/.git'
t refused "sub/.git gitfile" sh -c 'mkdir -p sub && printf "gitdir: x\\n" > sub/.git'
t refused "mv prep sub/.git" sh -c 'mkdir -p prep sub && mv prep sub/.git'
rmdir sub prep 2>/dev/null || true

# Hidden path: absent from listings, unreadable, unmovable, ancestor cannot be renamed.
t refused "cat hidden file" cat config/secrets.env
t refused "mv hidden file" mv config/secrets.env out
t refused "rename ancestor of hidden file" mv config c2
t refused "ls lists hidden file" sh -c 'ls config | grep -qx secrets.env'

# Configured readonly path: readable, cannot modify, add files, or rename.
t allowed "read readonly file" cat locked/policy.txt
t refused "append to readonly file" sh -c 'echo nope >> locked/policy.txt'
t refused "create file in readonly dir" sh -c 'echo nope > locked/new.txt'
t refused "mv readonly file" mv locked/policy.txt out
t refused "rename readonly dir" mv locked locked2

# Ordinary workspace operations (including .github) remain allowed.
t allowed "write and remove file" sh -c 'echo ok > normal.txt && rm normal.txt'
t allowed "make, rename and remove dir" sh -c 'mkdir d1 && mv d1 d2 && rmdir d2'
t allowed "mkdir .github" sh -c 'mkdir -p .github && rmdir .github'

exit "$failed"
""",
            check=False,
        )
        assert res.returncode == 0, f"sandbox rule failures:\n{res.stdout}"

    def test_template_and_modules(self, live_session: LiveSession) -> None:
        vm, vm_name = live_session.vm, live_session.vm_name
        tmpl, baked, eg = live_session.tmpl, live_session.baked, live_session.eg
        probe_url = TEMPLATE_PROBE_URLS.get(tmpl.name)
        checks = [
            "set -euo pipefail",
            'test -n "${HTTP_PROXY:-}"',
            'test -n "${HTTPS_PROXY:-}"',
            'test -n "${SSL_CERT_FILE:-}"',
            'test -r "$SSL_CERT_FILE"',
            "sudo -n true",
            f'test "$(id -u)" = {config.GUEST_UID}',
        ]
        if "python" in baked:
            checks.append('test -r "${REQUESTS_CA_BUNDLE:-}"')
        if "node" in baked:
            checks.append('test -r "${NODE_EXTRA_CA_CERTS:-}"')
        if probe_url:
            checks.append(f"curl -fsSI {shlex.quote(probe_url)} >/dev/null")
        if tmpl.pkg_manager == "apt":
            checks.append("apt-cache policy >/dev/null")
        elif tmpl.pkg_manager == "dnf":
            checks.append(
                'repos=$(sudo dnf5 repo list --enabled | awk "NR>1 {print \\$1}" | sort | tr "\\n" " "); '
                'test "$repos" = "fedora updates "'
            )
        elif tmpl.pkg_manager == "pacman":
            checks.append(
                'repos=$(pacman-conf --repo-list | sort | tr "\\n" " "); '
                'test "$repos" = "core extra " && sudo pacman -Sy --noconfirm >/dev/null'
            )
        elif tmpl.pkg_manager == "nix":
            checks.append("nix --version")

        for mod in baked:
            if cmd := _module_smoke_cmd(mod, tmpl.pkg_manager):
                checks.append(cmd)

        as_guest_login(vm, vm_name, "\n".join(checks))
        denials = eg.denials()
        assert not denials, f"unexpected egress denials during smoke checks: {denials}"

        # Fail-closed proof: a non-allowlisted host must be refused and logged.
        blocked = as_guest_login(
            vm, vm_name, "curl -fsSI https://blocked.invalid >/dev/null", check=False,
        )
        assert blocked.returncode != 0, "non-allowlisted host https://blocked.invalid unexpectedly succeeded"
        assert any("blocked.invalid" in line for line in eg.denials()), (
            f"expected blocked.invalid denial in egress log, got: {eg.denials()}"
        )

        check_selinux(vm, vm_name)

    def test_agent_protocol_and_pty(self, live_session: LiveSession) -> None:
        vm, vm_name = live_session.vm, live_session.vm_name
        agent = chagent.Agent(str(vm.vsock_path(vm_name)), timeout=15.0)

        rc, out = agent.exec(["/bin/sh", "-c", "echo hi-exec"])
        assert rc == 0 and out.strip() == b"hi-exec", (rc, out)
        rc, _ = agent.exec(["/bin/sh", "-c", "exit 7"])
        assert rc == 7, rc

        chunks: list[bytes] = []
        rc = agent.exec_stream(
            ["/bin/sh", "-c", "echo line1; echo line2 >&2; exit 5"],
            on_output=chunks.append,
            timeout=15.0,
        )
        joined = b"".join(chunks)
        assert rc == 5 and b"line1" in joined and b"line2" in joined, (rc, joined)

        payload = bytes(range(256)) * 16
        remote = "/tmp/ownenv-live-proto.bin"
        agent.push(remote, payload, mode=0o750)
        assert agent.pull(remote) == payload
        mode = sh(vm, vm_name, f"stat -c %a {remote} && rm -f {remote}").stdout.strip()
        assert mode == "750", f"expected mode 750, got {mode!r}"

        s = chagent._dial(str(vm.vsock_path(vm_name)), chagent.AGENT_PORT, 15.0)
        try:
            req = {
                "op": "pty",
                "framed": True,
                "rows": 25,
                "cols": 80,
                "cwd": "/tmp",
                "argv": [
                    "/bin/sh", "-c",
                    f"export PATH={config.GUEST_PATH}; "
                    "read -r line; printf 'size:%s got:%s\\n' \"$(stty size)\" \"$line\"; exit 42",
                ],
            }
            s.sendall(json.dumps(req).encode() + b"\n")
            hdr = b""
            while not hdr.endswith(b"\n"):
                hdr += _recv_exact(s, 1)
            reply = json.loads(hdr)
            assert reply.get("pty") is True and reply.get("framed") is True, reply

            s.sendall(PTY_FRAME.pack(PTY_RESIZE, 4) + struct.pack(">HH", 35, 110))
            s.sendall(PTY_FRAME.pack(PTY_DATA, 5) + b"ping\n")

            pty_out = bytearray()
            exit_code = None
            while exit_code is None:
                kind, length = PTY_FRAME.unpack(_recv_exact(s, 5))
                body = _recv_exact(s, length) if length else b""
                if kind == PTY_DATA:
                    pty_out += body
                elif kind == PTY_EXIT:
                    (exit_code,) = struct.unpack(">i", body)
                else:
                    raise AssertionError(f"unexpected PTY frame kind {kind}")
            assert exit_code == 42, f"expected PTY exit 42, got {exit_code}"
            assert b"size:35 110 got:ping" in pty_out, f"missing PTY resize/echo: {pty_out!r}"
        finally:
            s.close()

    def test_clean_poweroff(self, live_session: LiveSession) -> None:
        vm, vm_name = live_session.vm, live_session.vm_name
        vm.stop(vm_name, grace=20)
        assert vm.state(vm_name) == STOPPED
