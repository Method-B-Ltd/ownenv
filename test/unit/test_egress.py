"""Allowlist parsing, muting, and the egress report `ownenv status` prints."""

import shutil
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

from ownenv import cache, cli, config, egress, image, session, setup, systemd


def test_allowlist_hosts_ignores_layout():
    text = "# c\n\nExample.com  # trailing\n  *.pypi.org\n"
    assert egress.allowlist_hosts(text) == {"example.com", "*.pypi.org"}


def test_muted():
    patterns = {"telemetry.example.com", "*.noisy.org"}
    assert egress.muted("telemetry.example.com", patterns)
    assert egress.muted("noisy.org", patterns) and egress.muted("a.b.noisy.org", patterns)
    assert not egress.muted("example.com", patterns)
    assert not egress.muted("notnoisy.org", patterns)


def test_host_diff():
    assert egress.host_diff({"a", "b"}, {"b", "c"}) == "+a, -c"
    assert egress.host_diff({"a"}, {"a"}) == ""


def test_printable_escapes_control_characters():
    assert egress.printable("ok \x1b[31m ") == "ok \\x1b[31m\\u2028"


def test_merged_allowlist_and_project_files(roots):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    config.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    (config.CONFIG_DIR / "egress-allow.list").write_text("global.example.com\n")
    (config.PROJECTS_DIR / "demo.allow.list").write_text("mine.example.com\n")
    hosts = egress.allowlist_hosts(egress.merged_allowlist(egress.project_allow_files("demo")))
    assert hosts == {"global.example.com", "mine.example.com"}


def test_print_report(capsys):
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    config.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    (config.CONFIG_DIR / "egress-mute.list").write_text("*.noisy.org\n")
    egress.decision_log("demo").write_text(
        "2026-11-16T10:00:00 ALLOW pypi.org /simple\n"
        "2026-11-16T10:00:01 DENY t.noisy.org /x\n"
        "2026-11-16T10:00:02 DENY evil.example.com /\x1b[2J\n"
        "2026-11-16T10:00:03 ALLOW pypi.org /simple\n"
    )
    egress.print_report("demo")
    out = capsys.readouterr().out
    assert "4 requests this session, since 10:00:00" in out
    assert "   2 pypi.org" in out
    assert "t.noisy.org  (muted)" in out
    denials = out.split("recent denials:")[1]
    assert "evil.example.com /\\x1b[2J" in denials and "noisy" not in denials


def test_list_shows_projects_that_cannot_load(roots, capsys, monkeypatch):
    from ownenv import cli, systemd
    (a,) = roots("a")
    config.Project(name="good", roots=[a]).save()
    (config.PROJECTS_DIR / "broken.toml").write_text("paths = [\n")

    class _Absent:
        def state(self, name): return "ABSENT"

    monkeypatch.setattr(cli, "backend", lambda: _Absent())
    monkeypatch.setattr(systemd, "session_active", lambda name: False)
    cli.cmd_list(None)
    out = capsys.readouterr().out
    assert "good" in out and "broken" in out and "CANNOT LOAD" in out


def test_status_reports_stale_allowlist_only_when_session_is_active(roots, capsys, monkeypatch):
    import types
    from ownenv import cache, cli, session, systemd

    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    (config.PROJECTS_DIR / "demo.allow.list").write_text("new.example.com\n")
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    egress.live_allowlist("demo").write_text("old.example.com\n")

    class _Vm:
        def state(self, name): return "STOPPED"

    monkeypatch.setattr(cli, "backend", lambda: _Vm())
    monkeypatch.setattr(session, "pending_changes", lambda p: [])
    monkeypatch.setattr(cache, "problem", lambda: "")
    monkeypatch.setattr(cli.shells, "attached", lambda name: [])

    monkeypatch.setattr(systemd, "session_active", lambda name: False)
    cli.cmd_status(types.SimpleNamespace(project="demo"))
    assert "allowlist STALE" not in capsys.readouterr().out

    monkeypatch.setattr(systemd, "session_active", lambda name: True)
    cli.cmd_status(types.SimpleNamespace(project="demo"))
    out = capsys.readouterr().out
    assert "allowlist STALE" in out and "+new.example.com" in out and "-old.example.com" in out


def test_mitm_env_strips_host_secrets_and_session_vars(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-secret")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("XDG_SESSION_COOKIE", "secret-cookie")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("HOME", "/home/user")
    monkeypatch.setenv("LANG", "C.UTF-8")
    monkeypatch.setenv("LC_CTYPE", "C.UTF-8")
    monkeypatch.setenv("TZ", "UTC")

    env = egress._mitm_env({"OWNENV_ALLOWLIST": "/tmp/a"})
    assert env["PATH"] == "/usr/bin:/bin"
    assert env["HOME"] == "/home/user"
    assert env["LANG"] == "C.UTF-8"
    assert env["LC_CTYPE"] == "C.UTF-8"
    assert env["TZ"] == "UTC"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert env["OWNENV_ALLOWLIST"] == "/tmp/a"
    for leaked in (
        "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "SSH_AUTH_SOCK",
        "DBUS_SESSION_BUS_ADDRESS", "PYTHONPATH", "XDG_SESSION_COOKIE",
    ):
        assert leaked not in env


def test_mitm_run_cmd_hardens_transient_unit_and_clears_env():
    cmd = egress._mitm_run_cmd(
        "demo",
        ["/usr/lib/ownenv/mitmdump", "--set", "http3=false"],
        {"HOME": "/home/user", "OWNENV_LAUNCH": "abc"},
    )
    assert cmd[:2] == ["systemd-run", "--user"]
    assert "--unit=ownenv-mitm-demo.service" in cmd
    assert "--expand-environment=no" in cmd
    assert "--collect" not in cmd
    assert not any(arg.startswith("PartOf=") for arg in cmd)
    for prop in (
        "NoNewPrivileges=yes",
        f"MemoryMax={egress.MITM_MEMORY_MAX}",
        f"TasksMax={egress.MITM_TASKS_MAX}",
        f"LimitNOFILE={egress.MITM_LIMIT_NOFILE}",
        "UMask=0077",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "StandardOutput=journal",
        "StandardError=journal",
    ):
        assert prop in cmd, f"missing systemd property {prop}"
    sep = cmd.index("--")
    assert cmd[sep + 1].endswith("/env") and cmd[sep + 2:sep + 4] == ["-i", "--"]
    assert set(cmd[sep + 4:-3]) == {"HOME=/home/user", "OWNENV_LAUNCH=abc"}
    assert cmd[-3:] == ["/usr/lib/ownenv/mitmdump", "--set", "http3=false"]


def test_egress_passes_http3_false_and_rawtcp_false(monkeypatch):
    seen = {}

    class _Stop(Exception):
        pass

    def fake_start(name, argv, env, **_):
        seen["argv"], seen["env"] = argv, env
        raise _Stop

    monkeypatch.setattr(egress, "_start_mitm", fake_start)
    monkeypatch.setattr(egress, "_tool", lambda name: name)
    monkeypatch.setattr(cache, "session_env", lambda: {"OWNENV_CACHE": "127.0.0.1:3129"})
    monkeypatch.setenv("SUPER_SECRET", "nope")
    ca_dir = config.DATA_DIR / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "mitmproxy-ca.pem").write_text("dummy")
    (ca_dir / "mitmproxy-dhparam.pem").write_text("dummy")

    try:
        with egress.egress(
            name="demo", vsock_port=1, vsock_socket="/tmp/fake-vsock",
            services=[], settings=config.Settings(),
        ):
            pass
    except _Stop:
        pass
    assert "rawtcp=false" in seen["argv"] and "http3=false" in seen["argv"]
    assert "SUPER_SECRET" not in seen["env"]


@pytest.mark.parametrize("missing", ["mitmproxy-ca.pem", "mitmproxy-dhparam.pem"])
def test_egress_refuses_to_start_when_ca_files_are_missing(monkeypatch, missing):
    started = []
    monkeypatch.setattr(egress, "_start_mitm", lambda *a, **kw: started.append(a))
    monkeypatch.setattr(cache, "session_env", lambda: {"OWNENV_CACHE": "127.0.0.1:3129"})
    ca_dir = config.DATA_DIR / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    for name in ("mitmproxy-ca.pem", "mitmproxy-dhparam.pem"):
        if name != missing:
            (ca_dir / name).write_text("dummy")

    with pytest.raises(RuntimeError, match=f"{missing} is missing; run `ownenv setup`"):
        with egress.egress(
            name="demo", vsock_port=1, vsock_socket="/tmp/fake-vsock",
            services=[], settings=config.Settings(),
        ):
            pass
    assert started == [] and not list(config.LOG_DIR.glob("demo.*.py"))


def test_mitm_unit_poll_reports_running_exited_oom_and_ignores_transient_errors(monkeypatch):
    unit = egress._MitmUnit("ownenv-mitm-demo.service")

    def fake_show(stdout, rc=0):
        monkeypatch.setattr(
            systemd, "systemctl",
            lambda *a, **kw: subprocess.CompletedProcess(a, rc, stdout=stdout, stderr=""),
        )

    fake_show("ActiveState=active\nExecMainStatus=0\nResult=success\n")
    assert unit.poll() is None

    # Transient systemctl failure/timeout must NOT look like a clean exit.
    fake_show("", rc=124)
    assert unit.poll() is None
    fake_show("", rc=0)
    assert unit.poll() is None

    fake_show("ActiveState=inactive\nExecMainStatus=0\nResult=success\n")
    assert unit.poll() == 0

    fake_show("ActiveState=failed\nExecMainCode=1\nExecMainStatus=2\nResult=exit-code\n")
    assert unit.poll() == 2

    fake_show("ActiveState=failed\nExecMainCode=2\nExecMainStatus=9\nResult=oom-kill\n")
    assert unit.poll() == -9

    fake_show("ActiveState=failed\nExecMainCode=3\nExecMainStatus=11\nResult=core-dump\n")
    assert unit.poll() == -11

    fake_show("ActiveState=failed\nExecMainCode=0\nExecMainStatus=0\nResult=oom-kill\n")
    assert unit.poll() == 1


def test_mitm_unit_stop_sends_sigkill_on_timeout_and_resets_failed(monkeypatch):
    calls = []

    def fake_systemctl(*args, **kw):
        calls.append(args)
        rc = 124 if args[0] == "stop" else 0
        return subprocess.CompletedProcess(args, rc, stdout="", stderr="")

    monkeypatch.setattr(systemd, "systemctl", fake_systemctl)
    egress._MitmUnit("ownenv-mitm-demo.service").stop()
    assert calls == [
        ("stop", "ownenv-mitm-demo.service"),
        ("kill", "-s", "KILL", "ownenv-mitm-demo.service"),
        ("reset-failed", "ownenv-mitm-demo.service"),
    ]


def test_start_mitm_raises_on_nonzero_exit(monkeypatch):
    monkeypatch.setattr(
        systemd, "systemctl",
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout="", stderr=""),
    )
    monkeypatch.setattr(
        egress.subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(a, 1, stdout="", stderr="boom"),
    )
    with pytest.raises(RuntimeError, match="could not start ownenv-mitm-demo.service: boom"):
        egress._start_mitm("demo", ["mitmdump"], {})


def test_start_mitm_stops_unit_on_timeout(monkeypatch):
    calls = []

    def fake_systemctl(*args, **kw):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    def fake_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(a[0], 30)

    monkeypatch.setattr(systemd, "systemctl", fake_systemctl)
    monkeypatch.setattr(egress.subprocess, "run", fake_timeout)
    with pytest.raises(RuntimeError, match="timed out starting ownenv-mitm-demo.service"):
        egress._start_mitm("demo", ["mitmdump"], {})
    assert calls == [
        ("stop", "ownenv-mitm-demo.service"),
        ("reset-failed", "ownenv-mitm-demo.service"),
        ("stop", "ownenv-mitm-demo.service"),
        ("reset-failed", "ownenv-mitm-demo.service"),
    ]


def test_setup_ensure_ca_generates_readonly_store_for_mitmproxy(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")

    ca_dir = tmp_path / "ca"
    out = setup.ensure_ca(ca_dir)
    assert "wrote" in out
    assert stat.S_IMODE(ca_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((ca_dir / "mitmproxy-ca.pem").stat().st_mode) == 0o600
    assert stat.S_IMODE((ca_dir / "mitmproxy-ca-cert.pem").stat().st_mode) == 0o644
    assert stat.S_IMODE((ca_dir / "mitmproxy-dhparam.pem").stat().st_mode) == 0o644

    cert_text = (ca_dir / "mitmproxy-ca-cert.pem").read_text()
    key_text = (ca_dir / "mitmproxy-ca.pem").read_text()
    assert "-----BEGIN CERTIFICATE-----" in cert_text
    assert "PRIVATE KEY-----" in key_text and cert_text in key_text

    # Re-running without force keeps the existing CA and backfills dhparam if removed.
    (ca_dir / "mitmproxy-dhparam.pem").unlink()
    assert "kept" in setup.ensure_ca(ca_dir)
    assert (ca_dir / "mitmproxy-ca-cert.pem").read_text() == cert_text
    assert (ca_dir / "mitmproxy-dhparam.pem").exists()

    # Backfill OSError returns FAILED instead of raising.
    (ca_dir / "mitmproxy-dhparam.pem").unlink()
    with monkeypatch.context() as mp:
        mp.setattr(setup, "_write_atomic", lambda *a, **kw: (_ for _ in ()).throw(OSError("disk full")))
        backfill_err = setup.ensure_ca(ca_dir)
    assert "FAILED" in backfill_err and "disk full" in backfill_err

    # force=True regenerates a fresh CA and removes legacy mitmproxy-created files.
    for legacy in ("mitmproxy-ca.p12", "mitmproxy-ca-cert.cer", "mitmproxy-ca-cert.p12"):
        (ca_dir / legacy).write_bytes(b"stale")
    assert "wrote" in setup.ensure_ca(ca_dir, force=True)
    assert (ca_dir / "mitmproxy-ca-cert.pem").read_text() != cert_text
    for legacy in ("mitmproxy-ca.p12", "mitmproxy-ca-cert.cer", "mitmproxy-ca-cert.p12"):
        assert not (ca_dir / legacy).exists()

    # mitmproxy's CertStore must load the generated store with zero writes to ca_dir.
    mitm_site = Path("/usr/lib/ownenv-mitmproxy/site")
    if mitm_site.is_dir():
        ca_dir.chmod(0o500)
        try:
            r = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c",
                    f"import sys; sys.path.insert(0, {str(mitm_site)!r}); "
                    f"from mitmproxy.certs import CertStore; "
                    f"s = CertStore.from_store({str(ca_dir)!r}, 'mitmproxy', 2048); "
                    f"e = s.get_cert('example.com', [], None); "
                    f"assert s.default_ca.cn == 'mitmproxy' and e.cert.cn == 'example.com'",
                ],
                capture_output=True, text=True,
            )
            assert r.returncode == 0, r.stderr
        finally:
            ca_dir.chmod(0o700)


def test_mitm_units_lists_non_inactive_units(monkeypatch):
    sample = (
        "ownenv-mitm-demo.service   loaded active   running ownenv egress proxy (demo)\n"
        "ownenv-mitm-build.service  loaded failed   failed  ownenv egress proxy (build)\n"
        "ownenv-mitm-gone.service   loaded activating start ownenv egress proxy (gone)\n"
        "ownenv-mitm-dead.service   loaded inactive dead    ownenv egress proxy (dead)\n"
    )
    monkeypatch.setattr(
        systemd, "systemctl",
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=sample, stderr=""),
    )
    assert egress.mitm_units() == ["demo", "build", "gone"]

    monkeypatch.setattr(
        systemd, "systemctl",
        lambda *a, **kw: subprocess.CompletedProcess(a, 1, stdout="", stderr="bus error"),
    )
    assert egress.mitm_units() == []


def test_cmd_clean_stops_orphaned_mitm_units_including_deleted_and_build(roots, capsys, monkeypatch):
    (a, b) = roots("a", "b")
    config.Project(name="live", roots=[a]).save()
    config.Project(name="orphan", roots=[b]).save()

    stopped_vms: list[str] = []
    stopped_mitms: list[str] = []

    class _Vm:
        def state(self, name):
            return "RUNNING" if name == "orphan" else "STOPPED"

        def stop(self, name):
            stopped_vms.append(name)

    monkeypatch.setattr(cli, "backend", lambda: _Vm())
    monkeypatch.setattr(systemd, "session_active", lambda name: name == "live")
    monkeypatch.setattr(egress, "mitm_units", lambda: ["live", "orphan", "deleted-proj", "build"])
    monkeypatch.setattr(egress, "stop_mitm", lambda name: stopped_mitms.append(name))

    assert cli.cmd_clean(None) == 0
    assert stopped_vms == ["orphan"]
    assert stopped_mitms == ["orphan", "deleted-proj", "build"]
    out = capsys.readouterr().out
    assert "cleaned 4 orphan(s)" in out


def test_cmd_rm_stops_mitm_for_build_and_regular_project(roots, monkeypatch):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()

    events: list[tuple[str, str]] = []

    class _Vm:
        def exists(self, name): return True
        def destroy(self, name): events.append(("destroy", name))
        def stop(self, name): events.append(("vm_stop", name))

    monkeypatch.setattr(cli, "backend", lambda: _Vm())
    monkeypatch.setattr(
        systemd, "systemctl",
        lambda *args, **kw: (events.append(("systemctl", " ".join(args))),
                             subprocess.CompletedProcess(args, 0, stdout="", stderr=""))[1],
    )
    monkeypatch.setattr(egress, "stop_mitm", lambda name: events.append(("stop_mitm", name)))

    assert cli.cmd_rm(types.SimpleNamespace(project=image.BUILD_INSTANCE)) == 0
    assert events == [("stop_mitm", "build"), ("destroy", image.BUILD_INSTANCE)]

    events.clear()
    assert cli.cmd_rm(types.SimpleNamespace(project="demo")) == 0
    assert events == [
        ("systemctl", "stop ownenv@demo.service"),
        ("stop_mitm", "demo"),
        ("destroy", "demo"),
    ]


def test_session_teardown_stops_mitm_even_if_vm_stop_fails(monkeypatch):
    events: list[str] = []

    class _Vm:
        def stop(self, name, grace=0):
            events.append(f"vm.stop:{name}")
            raise RuntimeError("vm stop boom")

    monkeypatch.setattr(session, "backend", lambda: _Vm())
    monkeypatch.setattr(session, "stop_mitm", lambda name: events.append(f"stop_mitm:{name}"))
    monkeypatch.setattr(session, "_release_hostnames", lambda name: events.append(f"release:{name}"))

    with pytest.raises(RuntimeError, match="vm stop boom"):
        session.teardown("demo")
    assert events == ["vm.stop:demo", "stop_mitm:demo", "release:demo"]
