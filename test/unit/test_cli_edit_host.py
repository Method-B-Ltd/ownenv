"""Tests for `ownenv edit` and `ownenv host {allow,deny,mute}`."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ownenv import cli, config, egress, session, systemd


def _fake_editor(tmp_path: Path, body: str) -> Path:
    ed = tmp_path / "fake-editor"
    ed.write_text(f"#!/bin/sh\n{body}\n")
    ed.chmod(0o755)
    return ed


# -- ownenv edit -------------------------------------------------------------


def test_edit_opens_editor_and_validates_saved_config(roots, tmp_path, monkeypatch, capsys):
    (a,) = roots("a")
    p = config.Project(name="demo", roots=[a])
    p.save()

    ed = _fake_editor(tmp_path, 'sed -i \'s/^hidden = .*/hidden = [".env"]/\' "$1"')
    monkeypatch.setenv("VISUAL", str(ed))
    monkeypatch.delenv("EDITOR", raising=False)
    monkeypatch.setattr(cli, "backend", lambda: type("_Vm", (), {"state": lambda *_: "STOPPED"})())

    assert cli.main(["edit", "demo"]) == 0
    assert "saved" in capsys.readouterr().out
    assert config.Project.load("demo").hidden == [".env"]


def test_edit_reports_no_changes_when_untouched(roots, tmp_path, monkeypatch, capsys):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    ed = _fake_editor(tmp_path, "exit 0")
    monkeypatch.setenv("EDITOR", str(ed))
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setattr(cli, "backend", lambda: type("_Vm", (), {"state": lambda *_: "STOPPED"})())

    assert cli.main(["edit", "demo"]) == 0
    assert "no changes" in capsys.readouterr().out


def test_edit_fails_validation_on_bad_save_and_can_reopen_broken_file(
    roots, tmp_path, monkeypatch, capsys,
):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()

    bad_ed = _fake_editor(tmp_path, 'echo \'hiden = [".env"]\' >> "$1"')
    monkeypatch.setenv("VISUAL", str(bad_ed))
    assert cli.main(["edit", "demo"]) == 1
    assert "unknown key(s) hiden" in capsys.readouterr().err

    # Broken TOML can still be opened by explicit name to fix it.
    (config.PROJECTS_DIR / "demo.toml").write_text("paths = [\n")
    fix_ed = _fake_editor(tmp_path, f'printf \'paths = ["%s"]\\n\' "{a}" > "$1"')
    monkeypatch.setenv("VISUAL", str(fix_ed))
    monkeypatch.setattr(cli, "backend", lambda: type("_Vm", (), {"state": lambda *_: "STOPPED"})())

    assert cli.main(["edit", "demo"]) == 0
    assert config.Project.load("demo").roots == [a]


def test_edit_resolves_cwd_and_warns_if_running_vm_has_pending_changes(
    roots, tmp_path, monkeypatch, capsys,
):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    ed = _fake_editor(tmp_path, 'sed -i \'s/^expose = .*/expose = [3000]/\' "$1"')
    monkeypatch.setenv("VISUAL", str(ed))
    monkeypatch.chdir(a)
    monkeypatch.setattr(cli, "backend", lambda: type("_Vm", (), {"state": lambda *_: "RUNNING"})())
    monkeypatch.setattr(session, "pending_changes", lambda p: ["expose = [3000]"])

    assert cli.main(["edit"]) == 0
    err = capsys.readouterr().err
    assert "warning: demo:" in err and "expose = [3000]" in err


def test_edit_propagates_nonzero_editor_exit_code(roots, tmp_path, monkeypatch):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    ed = _fake_editor(tmp_path, "exit 42")
    monkeypatch.setenv("VISUAL", str(ed))
    assert cli.main(["edit", "demo"]) == 42


def test_edit_supports_editor_with_flags(roots, tmp_path, monkeypatch):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    marker = tmp_path / "ran"
    ed = _fake_editor(tmp_path, f'printf "%s\\n" "$@" > "{marker}"')
    monkeypatch.setenv("VISUAL", f"{ed} --wait")
    monkeypatch.setattr(cli, "backend", lambda: type("_Vm", (), {"state": lambda *_: "STOPPED"})())

    assert cli.main(["edit", "demo"]) == 0
    assert marker.read_text().splitlines() == ["--wait", str(config.PROJECTS_DIR / "demo.toml")]


# -- ownenv host {allow,deny,mute} -------------------------------------------


@pytest.mark.parametrize("bad", [
    "",
    "https://example.com",
    "example.com/path",
    "example.com:443",
    "*",
    "*.com",
    "foo bar.com",
    "example.com\n*.evil.com",
])
def test_normalize_host_pattern_rejects_invalid(bad):
    with pytest.raises(config.ConfigError, match="invalid host pattern"):
        egress.normalize_host_pattern(bad)


def test_host_allow_preserves_comments_is_idempotent_and_reloads_active_session(
    roots, monkeypatch, capsys,
):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    allow_file = config.PROJECTS_DIR / "demo.allow.list"
    allow_file.write_text("# project comment\nexisting.example.com  # keep me\n")

    monkeypatch.setattr(systemd, "session_active", lambda name: True)
    assert cli.main(["host", "allow", "API.Example.COM", "demo"]) == 0
    out = capsys.readouterr().out
    assert "allowed api.example.com" in out and "reloaded" in out
    assert "# project comment" in allow_file.read_text()
    assert "existing.example.com  # keep me" in allow_file.read_text()
    assert "api.example.com" in egress.allowlist_hosts(egress.live_allowlist("demo").read_text())

    # Second call is idempotent.
    assert cli.main(["host", "allow", "api.example.com", "demo"]) == 0
    assert allow_file.read_text().count("api.example.com") == 1


def test_host_allow_and_deny_global_reload_active_sessions_and_reject_project_arg(
    roots, monkeypatch, capsys,
):
    a, b = roots("a", "b")
    config.Project(name="alpha", roots=[a]).save()
    config.Project(name="beta", roots=[b]).save()
    monkeypatch.setattr(systemd, "session_active", lambda name: name == "alpha")

    assert cli.main(["host", "allow", "--global", "*.corp.example.com"]) == 0
    out = capsys.readouterr().out
    assert "reloaded running session(s): alpha" in out
    assert "*.corp.example.com" in egress.allowlist_hosts(egress.live_allowlist("alpha").read_text())
    assert not egress.live_allowlist("beta").exists()

    # Combining --global with a project name is rejected.
    assert cli.main(["host", "allow", "--global", "x.example.com", "alpha"]) == 1
    assert "cannot combine --global" in capsys.readouterr().err

    assert cli.main(["host", "deny", "-g", "*.corp.example.com"]) == 0
    out = capsys.readouterr().out
    assert "removed *.corp.example.com" in out and "reloaded running session(s): alpha" in out
    assert "*.corp.example.com" not in egress.allowlist_hosts(egress.live_allowlist("alpha").read_text())


def test_host_deny_removes_from_project_and_warns_when_still_allowed_elsewhere(
    roots, monkeypatch, capsys,
):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a], modules=["github"]).save()
    monkeypatch.setattr(systemd, "session_active", lambda name: False)

    # Allow then deny a project-only host.
    assert cli.main(["host", "allow", "only.example.com", "demo"]) == 0
    capsys.readouterr()
    assert cli.main(["host", "deny", "only.example.com", "demo"]) == 0
    assert "removed only.example.com" in capsys.readouterr().out
    # Denying again reports already denied cleanly.
    assert cli.main(["host", "deny", "only.example.com", "demo"]) == 0
    assert "already denied" in capsys.readouterr().out

    # Host allowed by a module -> warns and exits 1.
    assert cli.main(["host", "deny", "github.com", "demo"]) == 1
    err = capsys.readouterr().err
    assert "still allowed" in err and "module 'github'" in err

    # Host covered by a wildcard in the project allowlist -> warns and exits 1.
    assert cli.main(["host", "allow", "*.wild.example.com", "demo"]) == 0
    capsys.readouterr()
    assert cli.main(["host", "deny", "sub.wild.example.com", "demo"]) == 1
    err = capsys.readouterr().err
    assert "still allowed" in err and "*.wild.example.com" in err


def test_host_mute_project_and_global_suppresses_status_denials(roots, monkeypatch, capsys):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    monkeypatch.chdir(a)

    assert cli.main(["host", "mute", "*.noisy.example.com"]) == 0
    assert "muted *.noisy.example.com" in capsys.readouterr().out
    assert cli.main(["host", "mute", "*.noisy.example.com"]) == 0
    assert "already muted" in capsys.readouterr().out

    assert cli.main(["host", "mute", "--global", "telemetry.example.org"]) == 0
    assert "egress-mute.list" in capsys.readouterr().out

    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    egress.decision_log("demo").write_text(
        "2026-12-23T10:00:00 DENY sub.noisy.example.com /ping\n"
        "2026-12-23T10:00:01 DENY telemetry.example.org /t\n"
        "2026-12-23T10:00:02 DENY real.example.net /api\n"
    )
    egress.print_report("demo")
    out = capsys.readouterr().out
    denials = out.split("recent denials:")[1]
    assert "real.example.net" in denials
    assert "noisy.example.com" not in denials
    assert "telemetry.example.org" not in denials
