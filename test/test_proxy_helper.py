"""ownenv-proxy-helper runs as root, so it imports nothing from ownenv and keeps
its own copies of what it must agree with. Check that the copies still agree.
"""

import ast
import json
import os
import subprocess
import sys

from ownenv import config
from ownenv.config import SHARE

HELPER = SHARE / "proxy" / "ownenv-proxy-helper"


def _helper_pattern(name: str) -> str:
    for node in ast.parse(HELPER.read_text()).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets):
            return ast.literal_eval(node.value.args[0])
    raise AssertionError(f"{name} not found in {HELPER}")


def test_patterns_match_config():
    assert _helper_pattern("NAME_RE") == config.NAME_RE.pattern
    assert _helper_pattern("HOSTNAME_RE") == config.HOSTNAME_RE.pattern


def test_paths_match_config():
    """With no XDG overrides -- the helper reads the user's files from their
    home, and their runtime directory from its systemd default."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("XDG_")}
    env["HOME"] = "/home/someone"
    probe = (
        "import json; from ownenv import config, session;"
        "print(json.dumps([str(config.PROJECTS_DIR), str(config.expose_socket('p', 80)),"
        " str(session.SessionInfo.path('p'))]))"
    )
    projects, socket, info = json.loads(subprocess.run(
        [sys.executable, "-c", probe], env=env, check=True, capture_output=True, text=True,
        cwd=str(SHARE.parent / "src"),
    ).stdout)
    text = HELPER.read_text()
    uid = os.getuid()
    assert projects == "/home/someone/.config/ownenv/projects"
    assert '"HOME", "/nonexistent")) / ".config/ownenv/projects"' in text
    assert socket == f"/run/user/{uid}/ownenv/p/expose/80.sock"
    assert 'f"/run/user/{user.pw_uid}/ownenv/{name}/expose/{port}.sock"' in text
    assert info == f"/run/user/{uid}/ownenv/p/session.json"
    assert 'Path(f"/run/user/{os.getuid()}/ownenv")' in text and '"*/session.json"' in text
