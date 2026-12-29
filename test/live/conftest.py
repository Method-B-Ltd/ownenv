"""Pytest configuration for live Cloud Hypervisor VM tests (`pytest test/live`).

Runs against the user's real XDG directories, KVM, and built base images
(without `test/unit/conftest.py`'s XDG redirection or `_not_nested` override).
Skips cleanly when KVM, group membership, package cache, or base images are absent.
"""

from __future__ import annotations

import pytest

from ownenv import access, cache
from vm_helpers import discover_built_templates


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--template",
        action="append",
        default=[],
        help="template(s) to test in test_vm.py (default: all built templates)",
    )
    parser.addoption(
        "--skip-bootstrap",
        action="store_true",
        help="skip source-image NoCloud bootstrap tests",
    )


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "template_name" not in metafunc.fixturenames:
        return
    requested = metafunc.config.getoption("--template")
    targets = requested or discover_built_templates()
    if not targets:
        metafunc.parametrize(
            "template_name",
            [pytest.param("none", marks=pytest.mark.skip(reason="no built base images found under ch/base/"))],
            scope="class",
        )
        return
    metafunc.parametrize("template_name", targets, scope="class")


@pytest.fixture(scope="session", autouse=True)
def _require_live_env() -> None:
    if errs := access.problems():
        pytest.skip("live VM environment not available: " + "; ".join(errs))
    if why := cache.problem():
        pytest.skip(f"ownenv package cache unavailable: {why}")
