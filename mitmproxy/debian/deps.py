"""mitmproxy's requirements, as Ubuntu packages.

    deps.py SITE substvar   print the ${mitmproxy:Depends} substvar
    deps.py SITE check      fail if an installed version does not satisfy
                            mitmproxy's own requirement for it

ownenv-mitmproxy bundles only what Ubuntu cannot supply (requirements.txt);
everything else is Ubuntu's, so Ubuntu patches it. Both modes read mitmproxy's
own metadata from the bundled copy in SITE, so the dependencies always follow
the mitmproxy version actually packaged.

Depends carries lower bounds only. mitmproxy's upper bounds are the newest
versions it was tested with, not known incompatibilities, and as Depends they
would make apt remove ownenv on a release upgrade rather than let a rebuild
catch up. `check` enforces the full range at build time instead, against the
versions of the release being built for -- and test-against-system.sh runs
mitmproxy's own test suite against them.
"""

from __future__ import annotations

import email.parser
import pathlib
import sys
from importlib import metadata

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

# Supplied by requirements.txt, not by Ubuntu.
BUNDLED = {"mitmproxy", "mitmproxy-rs", "mitmproxy-linux", "h11"}

# Where Ubuntu's package name is not python3-<name>.
DEB_NAMES = {
    "argon2-cffi": "python3-argon2",
    "pyopenssl": "python3-openssl",
    "ruamel-yaml": "python3-ruamel.yaml",
}

# Accepted outside mitmproxy's range, with the reason. Each is a decision; add
# to this only after test-against-system.sh passes.
ACCEPTED = {
    # mitmproxy pins exactly 1.2.1. Ubuntu's 1.2.0 carries Ubuntu's security
    # fixes, and taking it is what keeps the package free of any wheel built
    # for one Python version.
    "brotli": "1.2.0",
    # Only the CA bundle, and Ubuntu's points at the system trust store, which
    # is what ownenv wants mitmproxy to trust anyway.
    "certifi": "2026.1.4",
}


def requirements(site: pathlib.Path) -> list[Requirement]:
    (meta,) = site.glob("mitmproxy-*.dist-info/METADATA")
    msg = email.parser.Parser().parsestr(meta.read_text(), headersonly=True)
    out = []
    for raw in msg.get_all("Requires-Dist", []):
        req = Requirement(raw)
        # Evaluated for the machine building the package, which is the release
        # it is built for: a marker such as python_version < "3.14" resolves
        # the same way on every machine running that release.
        if req.marker and not req.marker.evaluate({"extra": ""}):
            continue
        if canonicalize_name(req.name) in BUNDLED:
            continue
        out.append(req)
    return out


def deb_name(req: Requirement) -> str:
    name = canonicalize_name(req.name)
    return DEB_NAMES.get(name, f"python3-{name}")


def substvar(site: pathlib.Path) -> None:
    deps = []
    for req in requirements(site):
        name = canonicalize_name(req.name)
        lower = ACCEPTED.get(name) or next(
            (s.version for s in req.specifier if s.operator in (">=", "==")), None
        )
        deps.append(f"{deb_name(req)} (>= {lower})" if lower else deb_name(req))
    print("mitmproxy:Depends=" + ", ".join(deps))


def check(site: pathlib.Path) -> int:
    bad = 0
    for req in requirements(site):
        name = canonicalize_name(req.name)
        try:
            have = metadata.version(req.name)
        except metadata.PackageNotFoundError:
            print(f"deps.py: {req.name} is not installed; add {deb_name(req)} to Build-Depends")
            bad += 1
            continue
        if req.specifier.contains(have, prereleases=True):
            continue
        if name in ACCEPTED and have.startswith(ACCEPTED[name]):
            print(f"deps.py: accepting {req.name} {have} outside {req.specifier} (see ACCEPTED)")
            continue
        print(f"deps.py: {req.name} {have} is outside mitmproxy's {req.specifier}")
        bad += 1
    if bad:
        print("deps.py: run test-against-system.sh, then decide: bump mitmproxy, or "
              "add an ACCEPTED entry with the reason")
    return 1 if bad else 0


if __name__ == "__main__":
    site, mode = pathlib.Path(sys.argv[1]), sys.argv[2]
    sys.exit(check(site) if mode == "check" else substvar(site))
