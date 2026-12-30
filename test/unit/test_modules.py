"""Pluggable modules: loading, dependency order, selection, images, services, and about.md."""

import pytest

from ownenv import chimage, cli, config, egress, modules, session
from ownenv.config import (
    ConfigError,
    Project,
    Settings,
    Template,
    allocate_ports,
    effective_services,
    resolve_project_modules,
)


def _write_module(name: str, toml: str, files: dict[str, str] | None = None) -> None:
    d = config.MODULES_DIR / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "module.toml").write_text(toml)
    for rel, content in (files or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)


def test_all_shipped_modules_load_and_resolve():
    avail = modules.Module.available()
    expected = {
        "ubuntu-repos", "debian-repos", "fedora-repos", "arch-repos", "dev-tools", "build-tools",
        "python", "node", "rust",
        "container-registries", "docker", "podman",
        "claude", "pi", "antigravity",
        "github", "gitlab", "linux-images", "linux-kernel-dev", "nix", "playwright",
        "llamadillo",
    }
    assert expected <= set(avail)
    for name, mod in avail.items():
        assert mod.description, f"{name} missing description"
        resolved = modules.resolve([name])
        assert name in resolved.names


def test_shipped_templates():
    ub = Template.load("ubuntu")
    assert ub.name == "ubuntu"
    assert ub.os_family == "debian" and ub.pkg_manager == "apt"
    assert ub.requires == ["ubuntu-repos"]

    deb = Template.load("debian")
    assert deb.name == "debian"
    assert deb.os_family == "debian" and deb.pkg_manager == "apt"
    assert deb.requires == ["debian-repos"]

    fed = Template.load("fedora")
    assert fed.name == "fedora"
    assert fed.os_family == "fedora" and fed.pkg_manager == "dnf"
    assert fed.requires == ["fedora-repos"]
    assert fed.ca_path == "/etc/pki/ca-trust/source/anchors/ownenv-egress.crt"

    arch = Template.load("arch")
    assert arch.name == "arch"
    assert arch.os_family == "arch" and arch.pkg_manager == "pacman"
    assert arch.requires == ["arch-repos"]
    assert arch.ca_path == "/etc/ca-certificates/trust-source/anchors/ownenv-egress.crt"

    nix = Template.load("nixos")
    assert nix.os_family == "nixos" and nix.pkg_manager == "nix"
    assert nix.requires == ["nix"]


def test_invalid_cacheable_hosts_rejected(tmp_path):
    mod_dir = config.MODULES_DIR / "badcache"
    mod_dir.mkdir(parents=True)
    (mod_dir / "module.toml").write_text(
        'description = "bad"\ncacheable_hosts = ["*.example.com"]\n'
    )
    with pytest.raises(ConfigError, match="invalid cacheable_hosts"):
        modules.Module.load("badcache")


def test_selection_inherit_override_and_deltas():
    defaults = ["dev-tools", "python", "node", "github"]
    req = ["ubuntu-repos"]

    assert modules.select_names(None, defaults, template_requires=req) == [
        "ubuntu-repos", "dev-tools", "python", "node", "github",
    ]
    assert modules.select_names(["python", "claude"], defaults, template_requires=req) == [
        "ubuntu-repos", "python", "claude",
    ]
    assert modules.select_names([], defaults, template_requires=req) == ["ubuntu-repos"]
    assert modules.select_names(
        ["+rust", "-node", "-ubuntu-repos"], defaults, template_requires=req,
    ) == ["dev-tools", "python", "github", "rust"]
    # Builds keep template requirements even if the project excluded them at runtime.
    assert modules.select_names(
        ["+rust", "-ubuntu-repos"], defaults, template_requires=req, keep_template_requires=True,
    ) == ["ubuntu-repos", "dev-tools", "python", "node", "github", "rust"]

    with pytest.raises(ConfigError, match="cannot mix"):
        modules.select_names(["python", "+rust"], defaults, template_requires=req)


def test_topological_order_and_cycle_detection():
    r = modules.resolve(["claude", "rust", "docker"])
    assert r.names.index("node") < r.names.index("claude")
    assert r.names.index("build-tools") < r.names.index("rust")
    assert r.names.index("container-registries") < r.names.index("docker")

    _write_module("cyc-a", 'requires = ["cyc-b"]\n')
    _write_module("cyc-b", 'requires = ["cyc-a"]\n')
    with pytest.raises(ConfigError, match="cyclic module dependency"):
        modules.resolve(["cyc-a"])


def test_distro_compatibility_and_script_selection():
    _write_module(
        "salt",
        'description = "Salt"\n'
        'build_allow = ["packages.broadcom.com"]\n'
        '[packages]\napt = ["salt-minion"]\n',
        files={
            "files/etc/apt/sources.list.d/salt.sources": "Types: deb\n",
            "provision.debian.sh": "#!/bin/bash\n",
        },
    )
    mod = modules.Module.load("salt")
    assert mod.has_build_step("debian", "apt")
    assert mod.compatibility_problem("debian", "apt") is None
    assert "dnf" in (mod.compatibility_problem("fedora", "dnf") or "")
    assert [p.name for p in mod.provision_scripts("debian")] == ["provision.debian.sh"]

    # Runtime-only modules work on every distro.
    gh = modules.Module.load("github")
    assert not gh.has_build_step("fedora", "dnf")
    assert gh.compatibility_problem("fedora", "dnf") is None


@pytest.mark.parametrize("mount_toml, match", [
    ('kind = "state"\nhost = "/etc"\nguest = "/tmp/x"\n', "relative path"),
    ('kind = "state"\nhost = "../escape"\nguest = "/tmp/x"\n', "must not contain"),
    ('kind = "cache"\nhost = "c"\nguest = "/tmp/x"\nscope = "per-project"\n', "scope = 'shared'"),
    ('kind = "bogus"\nhost = "c"\nguest = "/tmp/x"\n', "'state' or 'cache'"),
])
def test_mount_validation(mount_toml, match):
    _write_module("bad-mt", f"[[mounts]]\n{mount_toml}")
    with pytest.raises(ConfigError, match=match):
        modules.Module.load("bad-mt")


def test_llamadillo_service_port_allocation_and_override(roots):
    (a,) = roots("a")
    p = Project(name="demo", roots=[a], modules=["llamadillo"])
    settings = Settings()

    wanted, defs = effective_services(p, settings)
    assert wanted == ["llamadillo"]
    assert defs["llamadillo"].unix_path == "/run/llamadillo/llama.sock"
    assert defs["llamadillo"].guest_port == 8081

    assert allocate_ports(p, settings)
    assert "llamadillo" in p.vsock_service_ports

    # config.toml overrides the module's default service definition.
    custom = Settings(services={"llamadillo": config.Service("llamadillo", "127.0.0.1:9000", guest_port=8081)})
    _, defs2 = effective_services(p, custom)
    assert defs2["llamadillo"].tcp == ("127.0.0.1", 9000)


def test_resolve_boot_inputs_reuses_superset_and_reports_missing():
    # Build a default ubuntu image with python + node baked in.
    d = chimage.cache_dir("ubuntu")
    d.mkdir(parents=True)
    (d / "base.qcow2").write_bytes(b"qcow2")
    chimage.manifest_path("ubuntu").write_text('{"template": "ubuntu", "modules": ["node", "python"]}\n')

    # Runtime narrowing: project only needs python -> reuses ubuntu with zero rebuild.
    boot = chimage.resolve_boot_inputs("ubuntu", ["python"], ["node", "python"], project_name="demo")
    assert boot.base == d / "base.qcow2"

    # Project adds rust -> reports missing module and exact build command.
    with pytest.raises(FileNotFoundError, match=r"missing module\(s\): rust"):
        chimage.resolve_boot_inputs("ubuntu", ["python", "rust"], ["node", "python"], project_name="demo")

    # Once the derived image exists, it is selected.
    key = modules.image_key("ubuntu", ["python", "rust"], ["node", "python"])
    kd = chimage.cache_dir(key)
    kd.mkdir(parents=True)
    (kd / "base.qcow2").write_bytes(b"qcow2-rust")
    chimage.manifest_path(key).write_text('{"template": "ubuntu", "modules": ["python", "rust"]}\n')
    boot2 = chimage.resolve_boot_inputs("ubuntu", ["python", "rust"], ["node", "python"], project_name="demo")
    assert boot2.base == kd / "base.qcow2"


def test_about_and_allowlist_reflect_enabled_modules(roots):
    (a,) = roots("a")
    p = Project(name="demo", roots=[a], modules=["python", "github", "llamadillo"])
    p.save()
    tmpl, resolved = resolve_project_modules(p, Settings())

    about = session._render_about(p, tmpl, resolved)
    assert "### Ubuntu (`apt`)" in about
    assert "### Python" in about
    assert "### Local LLM (`llamadillo`)" in about
    assert "### Docker" not in about

    hosts = egress.allowlist_hosts(egress.project_allowlist("demo", Settings()))
    assert {"archive.ubuntu.com", "changelogs.ubuntu.com", "pypi.org",
            "github.com", "release-assets.githubusercontent.com", "codeload.github.com"} <= hosts
    assert "api.anthropic.com" not in hosts
    assert "registry.npmjs.org" not in hosts


def test_cmd_modules_lists_available(capsys):
    config.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    (config.CONFIG_DIR / "config.toml").write_text('modules = ["python", "github"]\n')
    assert cli.cmd_modules(None) == 0
    out = capsys.readouterr().out
    assert "* python" in out and "* github" in out and "  claude" in out


def test_cmd_up_auto_builds_missing_base_image(roots, monkeypatch):
    import argparse
    import contextlib
    import types

    (a,) = roots("a")
    p = Project(name="demo", roots=[a], modules=["python", "rust"])
    p.save()

    events: list[tuple] = []
    running = {"active": False}

    monkeypatch.setattr(cli.access, "require", lambda *a, **k: None)
    monkeypatch.setattr(cli.cache, "require", lambda *a, **k: None)
    monkeypatch.setattr(cli.systemd, "session_active", lambda name: running["active"])
    monkeypatch.setattr(
        cli.systemd, "systemctl",
        lambda *a, **k: (events.append(("systemctl", a)), types.SimpleNamespace(returncode=0, stderr=""))[1],
    )
    monkeypatch.setattr(cli.shells, "registered", lambda name: contextlib.nullcontext())
    monkeypatch.setattr(cli.shells, "attached", lambda name: [])
    monkeypatch.setattr(cli, "_attach", lambda proj, cmd: (events.append(("attach", proj.name)), 0)[1])
    monkeypatch.setattr(cli, "_warn_if_pending", lambda proj: None)
    monkeypatch.setattr(
        cli.image, "build",
        lambda target, *a, **k: (events.append(("build", target)), 0)[1],
    )

    args = argparse.Namespace(project="demo", keep=True, command=[])

    # 1. No base image at all -> auto-builds interactively before starting the unit.
    assert cli.cmd_up(args) == 0
    assert events == [
        ("build", "demo"),
        ("systemctl", ("start", "ownenv@demo.service")),
        ("attach", "demo"),
    ]

    # 2. Default image exists but lacks `rust` -> auto-builds for the project.
    events.clear()
    d = chimage.cache_dir("ubuntu")
    d.mkdir(parents=True)
    (d / "base.qcow2").write_bytes(b"qcow2")
    chimage.manifest_path("ubuntu").write_text('{"template": "ubuntu", "modules": ["python"]}\n')
    assert cli.cmd_up(args) == 0
    assert events[0] == ("build", "demo")
    assert events[1] == ("systemctl", ("start", "ownenv@demo.service"))

    # 3. Session already running -> does not rebuild even when image lacks `rust`.
    events.clear()
    running["active"] = True
    assert cli.cmd_up(args) == 0
    assert ("build", "demo") not in events

    # 4. Base image covers all needed build modules -> no rebuild.
    events.clear()
    running["active"] = False
    chimage.manifest_path("ubuntu").write_text(
        '{"template": "ubuntu", "modules": ["build-tools", "python", "rust"]}\n'
    )
    assert cli.cmd_up(args) == 0
    assert events == [
        ("systemctl", ("start", "ownenv@demo.service")),
        ("attach", "demo"),
    ]


def test_podman_and_debian_repos_module_definitions():
    podman = modules.Module.load("podman")
    apt_pkgs = set(podman.packages["apt"])
    assert {"podman", "aardvark-dns", "podman-compose"} <= apt_pkgs

    deb = modules.Module.load("debian-repos")
    assert "*.deb.debian.org" in deb.allow
    assert ".deb.debian.org" in deb.cacheable_hosts

    fed = modules.Module.load("fedora-repos")
    assert "dl.fedoraproject.org" in fed.allow
    assert "dl.fedoraproject.org" in fed.cacheable_hosts

    arch = modules.Module.load("arch-repos")
    assert {"geo.mirror.pkgbuild.com", "fastly.mirror.pkgbuild.com"} <= set(arch.allow)
    assert {"geo.mirror.pkgbuild.com", "fastly.mirror.pkgbuild.com"} <= set(arch.cacheable_hosts)

    imgs = modules.Module.load("linux-images")
    assert {"geo.mirror.pkgbuild.com", "fastly.mirror.pkgbuild.com"} <= set(imgs.allow)


def test_all_shipped_modules_compatible_with_all_shipped_templates():
    avail = modules.Module.available()
    all_resolved = modules.resolve(list(avail))
    for tmpl_name in ("ubuntu", "debian", "fedora", "arch", "nixos"):
        tmpl = Template.load(tmpl_name)
        assert all_resolved.compatibility_problems(tmpl.os_family, tmpl.pkg_manager) == [], tmpl_name

    # Build-time modules on Fedora are recognized via packages.dnf or provision.sh.
    fed_build = set(all_resolved.build_modules("fedora", "dnf"))
    assert {
        "antigravity", "build-tools", "claude", "dev-tools",
        "docker", "node", "pi", "podman", "python", "rust",
    } <= fed_build

    # Build-time modules on Arch are recognised via packages.pacman or provision.sh.
    arch_build = set(all_resolved.build_modules("arch", "pacman"))
    assert {
        "antigravity", "build-tools", "claude", "dev-tools",
        "docker", "node", "pi", "podman", "python", "rust",
    } <= arch_build

    # Build-time modules on NixOS are recognized via packages.nix, module.nix, or provision.nixos.sh.
    nix_build = set(all_resolved.build_modules("nixos", "nix"))
    assert {
        "antigravity", "build-tools", "claude", "dev-tools",
        "docker", "node", "pi", "podman", "python", "rust",
    } <= nix_build

    # NixOS skips imperative provision.sh and only runs provision.nixos.sh.
    assert modules.Module.load("docker").provision_scripts("nixos") == []
    assert modules.Module.load("claude").provision_scripts("nixos") == []
    assert [p.name for p in modules.Module.load("antigravity").provision_scripts("nixos")] == [
        "provision.nixos.sh",
    ]
    assert [p.name for p in modules.Module.load("antigravity").provision_scripts("debian")] == [
        "provision.sh",
    ]
    assert [p.name for p in modules.Module.load("antigravity").provision_scripts("fedora")] == [
        "provision.sh",
    ]
    assert [p.name for p in modules.Module.load("antigravity").provision_scripts("arch")] == [
        "provision.sh",
    ]


def test_push_module_stage_for_nixos_stages_nix_modules_and_skips_imperative_scripts(monkeypatch):
    from ownenv import image

    pushed: dict[str, str] = {}

    class _FakeBackend:
        def push(self, name, content, dest, mode="0644"):
            pushed[dest] = content.decode() if isinstance(content, bytes) else content

    monkeypatch.setattr(image, "backend", lambda: _FakeBackend())
    tmpl = Template.load("nixos")

    # Without `claude`: no claude.nix, no claude in modules.txt, no Ubuntu provision.sh.
    resolved = modules.resolve(["nix", "python", "docker", "podman", "antigravity"])
    image._push_module_stage("ownenv-build", tmpl, resolved)

    assert "claude" not in pushed["/run/ownenv-build/modules.txt"].splitlines()
    assert {"nix", "python", "docker", "podman", "antigravity"} <= set(
        pushed["/run/ownenv-build/modules.txt"].splitlines()
    )
    pkgs = set(pushed["/run/ownenv-build/packages.txt"].splitlines())
    assert {"python3", "uv", "docker-compose", "podman-compose"} <= pkgs
    assert "/run/ownenv-build/nix/docker.nix" in pushed
    assert "/run/ownenv-build/nix/podman.nix" in pushed
    assert "/run/ownenv-build/nix/python.nix" in pushed
    assert "/run/ownenv-build/nix/antigravity.nix" in pushed
    assert "/run/ownenv-build/nix/claude.nix" not in pushed
    scripts = [k for k in pushed if k.startswith("/run/ownenv-build/scripts/")]
    assert len(scripts) == 1 and scripts[0].endswith("-antigravity.sh")
    assert "antigravity.google/cli/install.sh" in pushed[scripts[0]]

    # With `claude` and `pi`: both module.nix files are staged and use ownenv.allowUnfreePackages.
    pushed.clear()
    resolved2 = modules.resolve(["nix", "claude", "pi"])
    image._push_module_stage("ownenv-build", tmpl, resolved2)
    assert "claude" in pushed["/run/ownenv-build/modules.txt"].splitlines()
    assert "allowUnfreePackages" in pushed["/run/ownenv-build/nix/claude.nix"]
    assert "allowUnfreePackages" in pushed["/run/ownenv-build/nix/pi.nix"]
    assert "/run/ownenv-build/nix/node.nix" in pushed
