"""The attached-shell registry."""

import os
import subprocess

from ownenv import shells
from ownenv.config import runtime_dir


def test_registered_shell_is_listed_until_it_leaves():
    assert shells.attached("demo") == []
    with shells.registered("demo"):
        assert shells.attached("demo") == [(os.getpid(), os.getcwd())]
    assert shells.attached("demo") == []


def test_dead_or_recycled_pids_are_ignored():
    d = runtime_dir("demo")
    d.mkdir(parents=True)
    proc = subprocess.Popen(["true"])
    proc.wait()
    (d / f"shell.{proc.pid}").write_text("1\n/gone\n")
    # A live pid whose start time does not match is a recycled one.
    (d / f"shell.{os.getpid()}").write_text("1\n/recycled\n")
    (d / "shell.notapid").write_text("1\n/x\n")
    assert shells.attached("demo") == []
