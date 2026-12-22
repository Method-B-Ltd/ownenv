"""Point every XDG directory somewhere disposable before ownenv is imported.

config.py derives its paths at import time, so this has to run first -- which is
what conftest.py at module level guarantees.
"""

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

_XDG = Path(tempfile.mkdtemp(prefix="ownenv-test-xdg-"))
atexit.register(shutil.rmtree, _XDG, ignore_errors=True)
for var, sub in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                 ("XDG_CACHE_HOME", "cache"), ("XDG_STATE_HOME", "state"),
                 ("XDG_RUNTIME_DIR", "run")):
    os.environ[var] = str(_XDG / sub)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ownenv import config, nesting  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_xdg():
    """Each test starts with no projects, settings or templates."""
    yield
    for d in (config.CONFIG_DIR, config.DATA_DIR, config.CACHE_DIR, config.STATE_DIR,
              config.runtime_dir()):
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(autouse=True)
def _not_nested(monkeypatch, tmp_path):
    """Each test runs on a machine that is not an ownenv guest, whatever this one is.

    Developing ownenv happens inside ownenv, where /etc/ownenv/session.env is
    real: without this, every test would take the nested path (ownenv.nesting).
    A test of that path points SESSION_ENV at a file of its own.
    """
    monkeypatch.setattr(nesting, "SESSION_ENV", tmp_path / "no-session.env")
    monkeypatch.setattr(nesting, "outer", lambda: nesting.read(nesting.SESSION_ENV))


@pytest.fixture
def roots(tmp_path):
    """Make directories under tmp_path and return them, resolved."""
    def make(*names: str) -> list[Path]:
        out = []
        for n in names:
            p = tmp_path / n
            p.mkdir(parents=True, exist_ok=True)
            out.append(p.resolve())
        return out
    return make
