"""Session records and the guest's session.env."""

import json
import types

from ownenv import image
from ownenv.session import SessionInfo


def test_session_info_round_trip():
    info = SessionInfo(cid=7, egress=5001, mounts=[{"name": "a", "port": 5002, "path": "/a"}],
                       services={"llama": 5003}, expose=[3000], expose_secret="ab" * 16,
                       hostnames={"x.example.com": 3000}, references=["/r"])
    info.save("demo")
    assert SessionInfo.load("demo") == info


def test_session_info_from_an_older_ownenv():
    SessionInfo.path("demo").parent.mkdir(parents=True)
    SessionInfo.path("demo").write_text(json.dumps({"cid": 7, "egress": 5001, "mounts": [],
                                                    "retired_key": 1}))
    info = SessionInfo.load("demo")
    assert info.references is None and info.expose == [] and info.hostnames == {}


def test_session_info_absent():
    assert SessionInfo.load("nothing") is None


def test_session_env(monkeypatch):
    pushed = {}

    class _FakeBackend:
        def push(self, name, content, dest, mode="0644"):
            pushed[dest] = content

    monkeypatch.setattr(image, "backend", lambda *a, **k: _FakeBackend())
    image.push_session_env("vm", vsock_port=5001, ca_path="/etc/ownenv/ca.crt")
    assert pushed["/etc/ownenv/session.env"] == (
        "OWNENV_LISTEN_HOST=0.0.0.0\nOWNENV_LISTEN_PORT=8080\n"
        "OWNENV_VSOCK_PORT=5001\nOWNENV_FORWARD_ARGS=\n"
        # For an ownenv nested in this guest (ownenv.nesting).
        "OWNENV_EGRESS_PROXY=127.0.0.1:8080\nOWNENV_EGRESS_CA=/etc/ownenv/ca.crt\n"
    )
    image.push_session_env("vm", vsock_port=5001, ca_path="/c", FORWARD_ARGS="--forward 1:2",
                           WORKSPACE="/w")
    env = pushed["/etc/ownenv/session.env"]
    assert "OWNENV_FORWARD_ARGS=--forward 1:2\n" in env and env.endswith("OWNENV_WORKSPACE=/w\n")


def test_devices_are_agent_state_and_caches(roots):
    from ownenv import config, session
    from ownenv.config import Project

    (a,) = roots("a")
    mods = ["claude", "pi", "antigravity", "node", "python"]
    p = Project(name="demo", roots=[a], modules=mods)
    devs = session._devices(p)
    assert set(t for t, _, _ in devs) == {
        "st-claude", "st-pi", "st-gemini", "st-gemini-cfg", "st-pnpm", "st-uvcache",
    }
    by_tag = {t: (src, guest) for t, src, guest in devs}
    assert by_tag["st-gemini"] == (
        config.DATA_DIR / "agents" / "demo" / "gemini", f"{config.GUEST_HOME}/.gemini",
    )
    assert by_tag["st-gemini-cfg"] == (
        config.DATA_DIR / "agents" / "gemini-config", f"{config.GUEST_HOME}/.gemini/config",
    )

    isolated = Project(name="demo", roots=[a], modules=mods, isolated_agent_data=True)
    iso_by_tag = {t: src for t, src, _ in session._devices(isolated)}
    assert iso_by_tag["st-gemini"] == config.DATA_DIR / "agents" / "demo" / "gemini"
    assert iso_by_tag["st-gemini-cfg"] == config.DATA_DIR / "agents" / "demo" / "gemini-config"

    # Without agent/language modules, no extra state or cache mounts are attached.
    bare = Project(name="demo", roots=[a], modules=[])
    assert session._devices(bare) == []


def test_extra_mount_script_orders_gemini_mounts_and_binds_xdg(roots):
    from ownenv import config, session
    from ownenv.config import Project

    (a,) = roots("a")
    script = session._extra_mount_script(Project(name="demo", roots=[a], modules=["antigravity"]))
    i_gemini = script.index(f"mount -t virtiofs st-gemini {config.GUEST_HOME}/.gemini")
    i_cfg = script.index(f"mount -t virtiofs st-gemini-cfg {config.GUEST_HOME}/.gemini/config")
    i_xdg = script.index(
        f"mount --bind {config.GUEST_HOME}/.gemini/.xdg-antigravity "
        f"{config.GUEST_HOME}/.config/antigravity"
    )
    assert i_gemini < i_cfg < i_xdg


def test_guest_mount_script_quotes_special_paths(tmp_path):
    from ownenv import session
    from ownenv.config import Project

    tricky = tmp_path / "my project"
    tricky.mkdir()
    script = session._guest_mount_script(Project(name="demo", roots=[tricky]))
    assert "mkdir -p '/workspace/my project'" in script
    assert "mount -t virtiofs 'ws-my project' '/workspace/my project'" in script


_SYNC_FILES = (
    "antigravity-unified-session",
    "antigravity-cli/antigravity-oauth-token-unified",
    "antigravity-cli/antigravity-oauth-token",
    "antigravity-cli/settings.json",
    ".xdg-antigravity/credential-user-scope",
)


def test_state_sync_shares_atomic_renames_and_logout(tmp_path):
    import os
    import stat
    from ownenv.agent_sync import StateSync

    proj_a = tmp_path / "proj-a"
    proj_b = tmp_path / "proj-b"
    shared = tmp_path / "shared"

    sync_a = StateSync(proj_a, shared, _SYNC_FILES, enabled=True)
    sync_a.seed()

    def atomic_write(root, rel, content, mtime_ns):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(content)
        os.utime(tmp, ns=(mtime_ns, mtime_ns))
        os.replace(tmp, p)

    t1 = 1_700_000_000_000_000_000
    atomic_write(proj_a, "antigravity-unified-session", b"", t1)
    atomic_write(proj_a, "antigravity-cli/antigravity-oauth-token-unified", b"tok-v1", t1)
    atomic_write(proj_a, "antigravity-cli/settings.json", b'{"trustedWorkspaces":["/w/a"]}', t1)
    atomic_write(proj_a, ".xdg-antigravity/credential-user-scope", b"u1234", t1)
    sync_a.step()

    sync_b = StateSync(proj_b, shared, _SYNC_FILES, enabled=True)
    sync_b.seed()
    assert (proj_b / "antigravity-unified-session").read_bytes() == b""
    assert (proj_b / "antigravity-cli/antigravity-oauth-token-unified").read_bytes() == b"tok-v1"
    assert (proj_b / "antigravity-cli/settings.json").read_bytes() == b'{"trustedWorkspaces":["/w/a"]}'
    assert (proj_b / ".xdg-antigravity/credential-user-scope").read_bytes() == b"u1234"
    assert stat.S_IMODE((proj_b / "antigravity-cli/antigravity-oauth-token-unified").stat().st_mode) == 0o600
    assert stat.S_IMODE(shared.stat().st_mode) == 0o700

    t2 = t1 + 60_000_000_000
    atomic_write(proj_a, "antigravity-cli/antigravity-oauth-token-unified", b"tok-v2", t2)
    sync_a.step()
    sync_b.step()
    assert (proj_b / "antigravity-cli/antigravity-oauth-token-unified").read_bytes() == b"tok-v2"

    # Subsequent ticks do not bounce/rewrite files.
    ino_a = (proj_a / "antigravity-cli/antigravity-oauth-token-unified").stat().st_ino
    ino_b = (proj_b / "antigravity-cli/antigravity-oauth-token-unified").stat().st_ino
    ino_s = (shared / "antigravity-cli/antigravity-oauth-token-unified").stat().st_ino
    sync_a.step()
    sync_b.step()
    assert (proj_a / "antigravity-cli/antigravity-oauth-token-unified").stat().st_ino == ino_a
    assert (proj_b / "antigravity-cli/antigravity-oauth-token-unified").stat().st_ino == ino_b
    assert (shared / "antigravity-cli/antigravity-oauth-token-unified").stat().st_ino == ino_s

    (proj_a / "antigravity-cli/antigravity-oauth-token-unified").unlink()
    sync_a.step()
    assert not (shared / "antigravity-cli/antigravity-oauth-token-unified").exists()
    sync_b.step()
    assert not (proj_b / "antigravity-cli/antigravity-oauth-token-unified").exists()


def test_state_sync_disabled_when_isolated(tmp_path):
    from ownenv.agent_sync import StateSync

    proj = tmp_path / "proj"
    shared = tmp_path / "shared"
    (shared / "antigravity-cli").mkdir(parents=True)
    (shared / "antigravity-cli/settings.json").write_text('{"shared": true}')

    sync = StateSync(proj, shared, _SYNC_FILES, enabled=False)
    sync.seed()
    assert not (proj / "antigravity-cli/settings.json").exists()

    (proj / "antigravity-cli").mkdir(parents=True)
    (proj / "antigravity-cli/antigravity-oauth-token-unified").write_text("private")
    sync.step()
    assert not (shared / "antigravity-cli/antigravity-oauth-token-unified").exists()


def test_state_sync_refuses_guest_symlinks_and_oversized_files(tmp_path):
    from ownenv.agent_sync import MAX_BYTES, StateSync

    host_secret = tmp_path / "host-secret"
    host_secret.write_text("TOP-SECRET")
    host_dir = tmp_path / "host-dir"
    host_dir.mkdir()

    proj = tmp_path / "proj"
    shared = tmp_path / "shared"
    (proj / "antigravity-cli").mkdir(parents=True)
    (proj / "antigravity-cli/settings.json").symlink_to(host_secret)
    (proj / ".xdg-antigravity").symlink_to(host_dir)
    (proj / "antigravity-cli/antigravity-oauth-token-unified").write_bytes(
        b"x" * (MAX_BYTES + 1)
    )

    (shared / ".xdg-antigravity").mkdir(parents=True)
    (shared / ".xdg-antigravity/credential-user-scope").write_text("u999")
    (shared / "antigravity-cli").mkdir(parents=True)
    (shared / "antigravity-cli/settings.json").write_text("{}")

    sync = StateSync(proj, shared, _SYNC_FILES, enabled=True)
    sync.seed()
    sync.step()

    assert (shared / "antigravity-cli/settings.json").read_text() == "{}"
    assert host_secret.read_text() == "TOP-SECRET"
    assert not (host_dir / "credential-user-scope").exists()
    assert not (shared / "antigravity-cli/antigravity-oauth-token-unified").exists()


def test_stop_all_kills_what_ignores_sigterm():
    import subprocess, sys, time
    from ownenv import systemd
    stubborn = subprocess.Popen([sys.executable, "-c",
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print(flush=True); time.sleep(60)"],
        stdout=subprocess.PIPE)
    stubborn.stdout.readline()  # SIGTERM is ignored from here on
    polite = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    start = time.monotonic()
    systemd.stop_all([stubborn, polite], timeout=0.5)
    assert stubborn.returncode == -9 and polite.returncode == -15
    assert time.monotonic() - start < 5


def test_the_reverse_proxy_is_started_when_not_running(monkeypatch):
    from ownenv import systemd
    ran = []

    def run(argv, **_):
        ran.append(argv)
        rc = 3 if argv[1:3] == ["is-active", "--quiet"] and state["active"] is False else 0
        return types.SimpleNamespace(returncode=rc, stderr="")
    state = {"active": False}
    monkeypatch.setattr(systemd.subprocess, "run", run)
    monkeypatch.setenv("USER", "alice")
    systemd.ensure_proxy()
    assert ran[-1][:3] == ["systemctl", "start", "--no-ask-password"]
    state["active"] = True
    systemd.ensure_proxy()
    assert ran[-1] == ["systemctl", "reload", "--no-ask-password", "ownenv-proxy@alice.service"]


def test_bootstrap_seed_avoids_wait_online_stall(tmp_path, monkeypatch):
    """The NoCloud seed runs in local mode and cancels wait-online before networkd starts."""
    from ownenv.config import Template

    fake_guest = tmp_path / "ownenv-guest"
    fake_guest.write_bytes(b"ELF-stub")
    monkeypatch.setattr(image, "guest_binary", lambda: fake_guest)

    user_data, meta_data, network_config = image._bootstrap_seed_files(Template.load("ubuntu"))
    assert "dsmode: local\n" in meta_data
    assert "config: disabled\n" in network_config
    assert user_data.startswith("#cloud-config\n")
    assert "/run/cloud-init/.skip-network" in user_data
    assert "systemctl mask --now --no-block systemd-networkd-wait-online.service" in user_data
    assert "systemctl mask --runtime --now --no-block systemd-networkd-wait-online.service" in user_data
    assert "systemctl mask --now --no-block NetworkManager-wait-online.service" in user_data
    assert "systemctl mask --runtime --now --no-block NetworkManager-wait-online.service" in user_data
    assert f"chcon -t bin_t {image.GUEST_BIN}" in user_data


def test_nested_about_and_pending_changes(roots):
    from ownenv import config, session

    (a,) = roots("a")
    plain = config.Project(name="demo", roots=[a], modules=["python"], nested=False)
    tmpl, resolved = config.resolve_project_modules(plain)
    assert "Nested virtualisation" not in session._render_about(plain, tmpl, resolved)

    nested_proj = config.Project(name="demo", roots=[a], modules=["python"], nested=True)
    assert "Nested virtualisation" in session._render_about(nested_proj, tmpl, resolved)

    session.SessionInfo(cid=3, egress=5000, nested=False).save("demo")
    assert any("nested = True" in p for p in session.pending_changes(nested_proj))
    assert not any("nested" in p for p in session.pending_changes(plain))

    # Shipped templates add `user` to the `kvm` group for nested virtualisation.
    assert "usermod -aG kvm user" in (config.SHARE / "templates/ubuntu/provision.sh").read_text()
    assert "usermod -aG kvm user" in (config.SHARE / "templates/debian/provision.sh").read_text()
    assert "usermod -aG kvm user" in (config.SHARE / "templates/fedora/provision.sh").read_text()
    assert '"kvm"' in (config.SHARE / "templates/nixos/files/etc/nixos/ownenv.nix").read_text()


def test_push_runtime_files_skips_unchanged_binary(tmp_path, monkeypatch):
    import hashlib
    from ownenv.vmm import Result

    fake_guest = tmp_path / "ownenv-guest"
    fake_guest.write_bytes(b"guest-v1")
    guest_hash = hashlib.sha256(b"guest-v1").hexdigest()

    pushed = {}

    class _FakeBackend:
        def exec(self, name, *cmd, check=True, timeout=600):
            return Result(f"{guest_hash}  {image.GUEST_BIN}\n", "", 0)

        def push(self, name, content, dest, mode="0644"):
            pushed[dest] = (content, mode)

    monkeypatch.setattr(image, "guest_binary", lambda: fake_guest)
    monkeypatch.setattr(image, "_check_guest_binary", lambda p: None)
    monkeypatch.setattr(image, "backend", lambda *a, **k: _FakeBackend())

    image.push_runtime_files("demo")
    assert image.GUEST_BIN not in pushed, "unchanged binary must not be overwritten"
    assert f"{image.GUEST_LIB}/local-dirs.sh" in pushed


def test_push_units_installs_needrestart_override(monkeypatch):
    from ownenv.config import Template
    from ownenv.vmm import Result

    pushed = {}

    class _FakeBackend:
        def exec(self, name, *cmd, check=True, timeout=600):
            return Result("", "", 0)

        def push(self, name, content, dest, mode="0644"):
            pushed[dest] = content

    monkeypatch.setattr(image, "backend", lambda *a, **k: _FakeBackend())

    image.push_units("demo", Template.load("ubuntu"))
    assert image.NEEDRESTART_CONF_PATH in pushed
    assert "ownenv-ch-agent" in pushed[image.NEEDRESTART_CONF_PATH]
    assert "ownenv-egress" in pushed[image.NEEDRESTART_CONF_PATH]

    pushed.clear()
    image.push_units("demo", Template.load("nixos"))
    assert pushed == {}
