"""Tests for argparse-driven bash completion generation and runtime behavior."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
from pathlib import Path

import pytest

from ownenv import cli, completion, image


def _make_stub_systemctl(bin_dir: Path, active_projects: list[str]) -> None:
    lines = "\n".join(
        f"ownenv@{name}.service loaded active running ownenv session for {name}"
        for name in active_projects
    )
    stub = bin_dir / "systemctl"
    stub.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(lines)}\n")
    stub.chmod(0o755)


@pytest.fixture
def env_fixture(tmp_path):
    """Isolated XDG/share tree and bash completion runner."""
    cfg = tmp_path / "config"
    data = tmp_path / "data"
    state = tmp_path / "state"
    share = tmp_path / "share"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    # Projects
    projects_dir = cfg / "ownenv/projects"
    projects_dir.mkdir(parents=True)
    for name in ("alpha", "beta"):
        (projects_dir / f"{name}.toml").write_text('paths = ["/tmp"]\n')

    # Allowlists and egress logs for `ownenv host` completion
    (cfg / "ownenv/egress-allow.list").write_text("# comment\nglobal.example.com  # ok\n")
    (projects_dir / "alpha.allow.list").write_text("api.example.com\n*.cdn.example.com\n")
    log_dir = state / "ownenv/log"
    log_dir.mkdir(parents=True)
    (log_dir / "alpha.log").write_text(
        "2026-12-23T10:00:00 ALLOW api.example.com /ok\n"
        "2026-12-23T10:00:01 DENY blocked.example.org /x\n"
        "2026-12-23T10:00:02 DENY - internal\n"
        "2026-12-23T10:00:03 DENY other.example.net /y\n"
    )

    # Templates (overlap between user and share to test deduplication)
    for base, names in ((cfg / "ownenv/templates", ("custom", "ubuntu")),
                        (share / "templates", ("ubuntu", "nixos"))):
        for name in names:
            d = base / name
            d.mkdir(parents=True)
            (d / "provision.sh").write_text("#!/bin/sh\n")

    # Modules (overlap between user and share to test deduplication)
    for base, names in ((cfg / "ownenv/modules", ("rust", "localmod")),
                        (share / "modules", ("rust", "node", "python"))):
        for name in names:
            d = base / name
            d.mkdir(parents=True)
            (d / "module.toml").write_text('description = "test"\n')

    script = tmp_path / "ownenv.bash"
    script.write_text(completion.render_bash(str(share)))
    _make_stub_systemctl(bin_dir, [])

    def complete(words: list[str], *, cword: int | None = None, cwd: Path | None = None) -> list[str]:
        idx = len(words) - 1 if cword is None else cword
        quoted_words = " ".join(shlex.quote(w) for w in words)
        bash_cmd = (
            f"source {shlex.quote(str(script))}\n"
            f"COMP_WORDS=({quoted_words})\n"
            f"COMP_CWORD={idx}\n"
            "_ownenv\n"
            'printf "%s\\n" "${COMPREPLY[@]}"\n'
        )
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "XDG_CONFIG_HOME": str(cfg),
            "XDG_DATA_HOME": str(data),
            "XDG_STATE_HOME": str(state),
            "OWNENV_SHARE": str(share),
        }
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", bash_cmd],
            env=env,
            cwd=cwd or tmp_path,
            capture_output=True,
            text=True,
            check=True,
        )
        return [line for line in proc.stdout.splitlines() if line]

    return {
        "complete": complete,
        "cfg": cfg,
        "data": data,
        "share": share,
        "bin_dir": bin_dir,
        "script": script,
        "tmp_path": tmp_path,
    }


def test_generated_script_passes_bash_syntax_check_and_has_no_shebang():
    rendered = completion.render_bash("/usr/share/ownenv")
    assert not rendered.startswith("#!"), "bash-completion files must not have a shebang"
    proc = subprocess.run(["bash", "-n"], input=rendered, text=True, capture_output=True)
    assert proc.returncode == 0, proc.stderr


def test_extract_spec_covers_all_public_commands_and_excludes_internal_verbs():
    specs = {s.name: s for s in completion.extract_spec()}
    for verb in cli.INTERNAL_VERBS:
        assert verb not in specs
    assert {"init", "fetch", "build", "up", "shell", "down", "reload", "rm", "reset",
            "status", "list", "modules", "cache", "clean", "setup", "edit", "host"} <= set(specs)
    assert [c.name for c in specs["host"].subcommands] == ["host allow", "host deny", "host mute"]
    assert specs["up"].takes_command and specs["shell"].takes_command
    assert not specs["down"].takes_command


def test_extract_spec_rejects_unmapped_value_option():
    p = cli.build_parser()
    sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
    sub.choices["status"].add_argument("--format")
    with pytest.raises(ValueError, match="ownenv status --format"):
        completion.extract_spec(p)


def test_extract_spec_rejects_stale_completer_entry(monkeypatch):
    monkeypatch.setitem(completion.COMPLETERS, ("status", "--nonexistent"), "none")
    with pytest.raises(ValueError, match="stale COMPLETERS"):
        completion.extract_spec()


def test_subcommand_completion_excludes_internal_verbs(env_fixture):
    got = set(env_fixture["complete"](["ownenv", ""]))
    assert {"up", "down", "init", "build", "shell", "cache", "status"} <= got
    assert not (got & set(cli.INTERNAL_VERBS))
    assert sorted(env_fixture["complete"](["ownenv", "re"])) == ["reload", "reset"]


def test_flag_and_static_choice_completion(env_fixture):
    complete = env_fixture["complete"]
    assert set(complete(["ownenv", "init", "-"])) == {"--path", "--template", "--module", "--force"}
    assert set(complete(["ownenv", "down", "-"])) == {"--force", "-f"}
    assert set(complete(["ownenv", "cache", ""])) == {"status", "clear"}
    assert complete(["ownenv", "cache", "cl"]) == ["clear"]


def test_project_and_running_session_completion(env_fixture):
    complete = env_fixture["complete"]
    # No active sessions -> fallback to all registered projects.
    assert set(complete(["ownenv", "up", ""])) == {"alpha", "beta"}
    assert set(complete(["ownenv", "up", "--keep", ""])) == {"alpha", "beta"}
    assert set(complete(["ownenv", "down", ""])) == {"alpha", "beta"}

    # Active session -> shell/down/reload narrow to running sessions.
    _make_stub_systemctl(env_fixture["bin_dir"], ["alpha"])
    assert complete(["ownenv", "shell", ""]) == ["alpha"]
    assert complete(["ownenv", "down", ""]) == ["alpha"]
    assert complete(["ownenv", "reload", ""]) == ["alpha"]
    assert complete(["ownenv", "reload", "--all", ""]) == []
    # `up` and `status` still show all registered projects.
    assert set(complete(["ownenv", "up", ""])) == {"alpha", "beta"}
    assert set(complete(["ownenv", "status", ""])) == {"alpha", "beta"}


def test_rm_includes_build_instance_only_when_state_exists(env_fixture):
    complete = env_fixture["complete"]
    assert set(complete(["ownenv", "rm", ""])) == {"alpha", "beta"}
    (env_fixture["data"] / "ownenv/ch/state" / image.BUILD_INSTANCE).mkdir(parents=True)
    assert set(complete(["ownenv", "rm", ""])) == {"alpha", "beta", image.BUILD_INSTANCE}


def test_init_completers_dirs_templates_and_module_deltas(env_fixture):
    complete = env_fixture["complete"]
    root = env_fixture["tmp_path"]
    (root / "dir-one").mkdir()
    (root / "dir-two").mkdir()
    (root / "dir-file").write_text("not a dir\n")

    # Positional name is intentionally not completed.
    assert complete(["ownenv", "init", ""]) == []
    assert complete(["ownenv", "init", "--template", "ubuntu", ""]) == []

    # --path completes directories only.
    assert sorted(complete(["ownenv", "init", "--path", "dir-"], cwd=root)) == ["dir-one", "dir-two"]

    # --template deduplicates user + share templates and handles `=` forms.
    assert sorted(complete(["ownenv", "init", "--template", ""])) == ["custom", "nixos", "ubuntu"]
    assert complete(["ownenv", "init", "--template=ub"]) == ["--template=ubuntu"]
    assert complete(["ownenv", "init", "--template", "=", "ub"]) == ["ubuntu"]
    assert sorted(complete(["ownenv", "init", "--template", "="])) == ["custom", "nixos", "ubuntu"]

    # --module supports bare names and +/- deltas (including leading `-` not treated as a flag).
    assert sorted(complete(["ownenv", "init", "--module", ""])) == ["localmod", "node", "python", "rust"]
    assert complete(["ownenv", "init", "--module", "+r"]) == ["+rust"]
    assert complete(["ownenv", "init", "--module", "-n"]) == ["-node"]


def test_build_completes_targets_and_csv_module_deltas(env_fixture):
    complete = env_fixture["complete"]
    assert sorted(complete(["ownenv", "build", ""])) == [
        "alpha", "beta", "custom", "nixos", "ubuntu",
    ]
    assert sorted(complete(["ownenv", "build", "--modules", "+rust,"])) == [
        "+rust,localmod", "+rust,node", "+rust,python",
    ]
    assert complete(["ownenv", "build", "--modules", "+rust,-n"]) == ["+rust,-node"]
    assert complete(["ownenv", "build", "--modules=+rust,+p"]) == ["--modules=+rust,+python"]


def test_double_dash_stops_completion_for_guest_commands(env_fixture):
    complete = env_fixture["complete"]
    assert complete(["ownenv", "up", "alpha", "--", ""]) == []
    assert complete(["ownenv", "up", "--", "-"]) == []
    assert complete(["ownenv", "shell", "alpha", "--", "a"]) == []


def test_edit_and_host_nested_completions(env_fixture):
    complete = env_fixture["complete"]
    assert sorted(complete(["ownenv", "fetch", ""])) == ["custom", "nixos", "ubuntu"]
    assert set(complete(["ownenv", "fetch", "-"])) == {"--force"}
    assert set(complete(["ownenv", "edit", ""])) == {"alpha", "beta"}
    assert sorted(complete(["ownenv", "host", ""])) == ["allow", "deny", "mute"]
    assert complete(["ownenv", "host", "al"]) == ["allow"]
    assert set(complete(["ownenv", "host", "allow", "-"])) == {"--global", "-g"}
    assert sorted(complete(["ownenv", "host", "allow", ""])) == [
        "blocked.example.org", "other.example.net",
    ]
    assert sorted(complete(["ownenv", "host", "mute", ""])) == [
        "blocked.example.org", "other.example.net",
    ]
    assert sorted(complete(["ownenv", "host", "deny", ""])) == [
        "*.cdn.example.com", "api.example.com", "global.example.com",
    ]
    # Second positional completes projects unless --global / -g was passed.
    assert set(complete(["ownenv", "host", "allow", "blocked.example.org", ""])) == {"alpha", "beta"}
    assert sorted(complete(["ownenv", "host", "allow", "--global", ""])) == [
        "blocked.example.org", "other.example.net",
    ]
    assert complete(["ownenv", "host", "allow", "--global", "blocked.example.org", ""]) == []
    assert complete(["ownenv", "host", "deny", "-g", "api.example.com", ""]) == []
