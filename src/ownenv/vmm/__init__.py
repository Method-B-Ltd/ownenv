"""Cloud Hypervisor VMM types and backend entry point."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


class VmmError(Exception):
    """Raised when a VMM operation fails."""


RUNNING = "RUNNING"
STOPPED = "STOPPED"
ABSENT = "ABSENT"


@dataclass
class Result:
    stdout: str
    stderr: str
    returncode: int


@dataclass
class WorkspaceMount:
    """Workspace root to share into the guest with host-enforced path rules."""

    name: str
    host_path: Path
    guest_path: str
    tag: str
    readonly: list[str] = field(default_factory=list)
    hidden: list[str] = field(default_factory=list)
    readonly_names: list[str] = field(default_factory=list)


@dataclass
class VmSpec:
    """Configuration for a single VM."""

    name: str
    base_image: Path
    seed_disk: Path | None = None  # optional read-only NoCloud seed (image builds)
    disk: str = ""  # root disk ceiling (grow-only, sparse overlay)
    vcpus: int = 2
    nested: bool = False
    memory: str = "2G"
    balloon: str = "0"  # memory held back from the guest; 0 = full limit
    cid: int = 3
    workspace: list[WorkspaceMount] = field(default_factory=list)
    # Persistent host directories (agent state, caches) as (tag, host_src, guest_path).
    extra_disks: list[tuple[str, Path, str]] = field(default_factory=list)
    # Read-only reference trees as (tag, host_src, guest_path).
    references: list[tuple[str, Path, str]] = field(default_factory=list)


def backend():
    """Return a CloudHypervisor backend instance."""
    from .ch import CloudHypervisor

    return CloudHypervisor()
