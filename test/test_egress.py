"""Allowlist parsing, muting, and the egress report `ownenv status` prints."""

from ownenv import config, egress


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
