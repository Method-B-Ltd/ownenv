"""The guest units exist twice: as files pushed into an imperative image, and as
NixOS declarations in the nixos template. Nothing at runtime notices if the two
drift apart -- a NixOS session simply runs a different command -- so check here
that they agree on what each unit runs and how.
"""

import re

import pytest

from ownenv.config import SHARE
from ownenv.image import GUEST_BIN, GUEST_LIB, GUEST_UNITS

NIX = SHARE / "templates" / "nixos" / "files" / "etc" / "nixos" / "ownenv.nix"


def _unit_file(unit: str) -> dict[str, str]:
    text = (SHARE / "guest" / unit).read_text().replace("\\\n", " ")
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith(("#", "[")):
            key, _, value = line.partition("=")
            out[key.strip()] = " ".join(value.split())
    return out


def _nix_unit(unit: str) -> dict[str, str]:
    """The settings ownenv.nix gives one unit, as they reach the unit file."""
    nix = NIX.read_text()
    name = unit.removesuffix(".service")
    start = nix.index(f"systemd.services.{name} = {{")
    end = nix.find("systemd.services.", start + 1)
    block = re.sub(r"#.*", "", nix[start:end if end != -1 else None])

    def string(key: str) -> str | None:
        m = re.search(rf"\b{key}\s*=\s*((?:\"[^\"]*\"\s*\+?\s*)+);", block)
        if not m:
            return None
        value = "".join(re.findall(r'"([^"]*)"', m.group(1)))
        value = value.replace("${guestBin}", GUEST_BIN).replace("${guestLib}", GUEST_LIB)
        return " ".join(value.replace("\\${", "${").split())

    out = {k: v for k in ("ExecStart", "Type", "EnvironmentFile", "description")
           if (v := string(k)) is not None}
    if m := re.search(r"\bafter\s*=\s*\[([^\]]*)\]", block):
        out["After"] = " ".join(re.findall(r'"([^"]*)"', m.group(1)))
    return out


@pytest.mark.parametrize("unit", GUEST_UNITS)
def test_nix_declares_the_same_unit(unit):
    file, nix = _unit_file(unit), _nix_unit(unit)
    for key in ("ExecStart", "Type", "EnvironmentFile"):
        assert nix.get(key) == file.get(key), key
    assert nix.get("description") == file.get("Description")
    assert nix.get("After") == file.get("After")


def test_nix_declares_the_agent_unit():
    """The agent exists both as a pushed file (imperative build bootstrap) and as
    a NixOS declaration (so a user `nixos-rebuild switch` cannot drop it). They
    must run the same thing."""
    file, nix = _unit_file("ownenv-ch-agent.service"), _nix_unit("ownenv-ch-agent.service")
    assert nix.get("ExecStart") == file.get("ExecStart")
    assert nix.get("description") == file.get("Description")
    assert nix.get("After") == file.get("After")
