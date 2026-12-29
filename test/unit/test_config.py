"""Project, Template and Settings: loading, saving, validation, port allocation."""

import os

import pytest

from ownenv import config
from ownenv.config import (
    ConfigError,
    Mount,
    Project,
    Settings,
    Template,
    allocate_ports,
    user_port_range,
)


def _write_project(name: str, text: str) -> None:
    config.PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    (config.PROJECTS_DIR / f"{name}.toml").write_text(text)


# -- load / save -------------------------------------------------------------


def test_round_trip_preserves_every_field(roots):
    a, b, ref = roots("a", "b", "elsewhere/ref")
    p = Project(
        name="demo", roots=[a, b], template="nixos", modules=["+rust", "-node"],
        host_services=["llama"], readonly=["a/results"], hidden=[".env"],
        local=[".venv"], reference=[ref], expose=[3000, 5173],
        hostnames={"demo.example.com": 3000}, memory="4GiB", cpu="2", disk="40GiB",
        nested=True, isolated_agent_data=True, vsock_egress_port=5001,
        vsock_service_ports={"llama.x": 5005},
    )
    p.save()
    assert Project.load("demo") == p


def test_defaults_match_dataclass(roots):
    (a,) = roots("a")
    _write_project("demo", f'paths = ["{a}"]\n')
    p = Project.load("demo")
    assert p == Project(name="demo", roots=[a])
    assert p.readonly == [] and p.local == [] and p.template == "" and p.modules is None
    assert p.nested is False


def test_paths_must_be_a_list(roots):
    (a,) = roots("a")
    _write_project("demo", f'paths = "{a}"\n')
    with pytest.raises(ConfigError, match="must be a list"):
        Project.load("demo")


def test_missing_paths_is_an_error():
    _write_project("demo", 'template = "ubuntu"\n')
    with pytest.raises(ConfigError, match="missing required key 'paths'"):
        Project.load("demo")



def test_unknown_key_will_not_start(roots):
    # A misspelled `hidden` would otherwise leave the file visible to the agent.
    (a,) = roots("a")
    _write_project("demo", f'paths = ["{a}"]\nhiden = [".env"]\nvsock_egress_port = 5\n')
    p = Project.load("demo")
    assert any("unknown key(s) hiden" in x for x in p.problems())
    with pytest.raises(ConfigError, match="hiden"):
        p.check()
    # Still listed, and still holding its ports.
    assert [q.name for q in Project.all()] == ["demo"]
    assert p.vsock_egress_port == 5
    # Never written back.
    p.save()
    assert "hiden" not in p.config_path.read_text()
    assert "unknown_keys" not in p.config_path.read_text()


def test_all_skips_broken_files(roots):
    (a,) = roots("a")
    _write_project("good", f'paths = ["{a}"]\n')
    _write_project("bad", "paths = [\n")
    _write_project("worse", 'template = "x"\n')
    assert [p.name for p in Project.all()] == ["good"]
    assert set(Project.unloadable()) == {"bad", "worse"}
    assert "missing required key" in Project.unloadable()["worse"]



def test_for_cwd_picks_the_deepest_root(roots):
    outer, inner = roots("outer", "outer/inner")
    Project(name="outer", roots=[outer]).save()
    Project(name="inner", roots=[inner]).save()
    assert Project.for_cwd(inner / ".").name == "inner"
    assert Project.for_cwd(outer).name == "outer"
    with pytest.raises(ConfigError, match="no ownenv project covers"):
        Project.for_cwd(outer.parent)


# -- problems ----------------------------------------------------------------


def test_clean_project_has_no_problems(roots):
    (a,) = roots("a")
    assert Project(name="demo", roots=[a]).problems() == []


@pytest.mark.parametrize("kwargs, match", [
    ({"expose": [True]}, "not a TCP port"),
    ({"expose": [70000]}, "not a TCP port"),
    ({"expose": [80, 80]}, "listed twice"),
    ({"expose": [80], "hostnames": {"Bad.Example.com": 80}}, "not a usable hostname"),
    ({"expose": [80], "hostnames": {"ok.example.com": 81}}, "not in `expose`"),
])
def test_problems(roots, kwargs, match):
    (a,) = roots("a")
    problems = Project(name="demo", roots=[a], **kwargs).problems()
    assert any(match in p for p in problems), problems


def test_reserved_name(roots):
    (a,) = roots("a")
    assert any("reserved" in p for p in Project(name="build", roots=[a]).problems())


def test_colliding_basenames(roots):
    a, b = roots("one/src", "two/src")
    assert any("both mount at" in p for p in Project(name="demo", roots=[a, b]).problems())


def test_reference_problems(roots):
    a, other_a, ref = roots("a", "x/a", "ref")
    assert any("already a root" in p
               for p in Project(name="d", roots=[a], reference=[a]).problems())
    assert any("same name as the root" in p
               for p in Project(name="d", roots=[a], reference=[other_a]).problems())
    assert Project(name="d", roots=[a], reference=[ref]).problems() == []


def test_root_overlapping_ownenv_state(roots):
    config.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    problems = Project(name="demo", roots=[config.CONFIG_DIR.parent]).problems()
    assert any("overlaps ownenv's own configuration" in p for p in problems)


def test_hostname_clash(roots):
    a, b = roots("a", "b")
    Project(name="one", roots=[a], expose=[80], hostnames={"x.example.com": 80}).save()
    two = Project(name="two", roots=[b], expose=[80], hostnames={"x.example.com": 80})
    assert any("also claimed by project 'one'" in p for p in two.problems())


# -- rules_for ---------------------------------------------------------------


def test_rules_for_scopes_by_root_name(roots):
    a, b = roots("alpha", "beta")
    p = Project(name="demo", roots=[a, b])
    entries = [".git/hooks", "alpha/results", "beta/secret", "alpha"]
    assert p.rules_for(Mount(a), entries) == [".git/hooks", "results", "alpha"]
    assert p.rules_for(Mount(b), entries) == [".git/hooks", "secret", "alpha"]


# Reject path rules that patched virtiofsd would not match.
@pytest.mark.parametrize("key", ["readonly", "hidden"])
@pytest.mark.parametrize("entry, why", [
    ("./secret.txt", "`.` or `..` component"),
    ("a/../ro.txt", "`.` or `..` component"),
    ("config/.", "`.` or `..` component"),
    ("..", "`.` or `..` component"),
    ("/etc/passwd", "is absolute"),
    ("", "names no path"),
    ("//", "is absolute"),
    # Scoped: what reaches the server is the part after the root's name.
    ("alpha/./secret.txt", "(for alpha, './secret.txt')"),
])
def test_rules_that_would_match_nothing_are_problems(roots, key, entry, why):
    (a,) = roots("alpha")
    problems = Project(name="demo", roots=[a], **{key: [entry]}).problems()
    assert [p for p in problems if p.startswith(f"{key}: {entry!r}") and why in p], problems


def test_an_unscoped_bad_rule_is_reported_once(roots):
    a, b = roots("alpha", "beta")
    problems = Project(name="demo", roots=[a, b], hidden=["./x"]).problems()
    assert len([p for p in problems if "./x" in p]) == 1, problems


@pytest.mark.parametrize("entry", [
    ".git/hooks", "dist/", "config//secrets.env", "...", "a/.b/c..", "alpha/results",
])
def test_plain_rules_are_not_problems(roots, entry):
    (a,) = roots("alpha")
    assert Project(name="demo", roots=[a], readonly=[entry], hidden=[entry]).problems() == []


# -- ports -------------------------------------------------------------------


def test_user_port_range_is_per_uid():
    lo, hi = user_port_range(Settings())
    assert hi - lo + 1 == config.USER_BLOCK
    assert lo == 100_000 + (os.getuid() % 1_000_000) * config.USER_BLOCK


def test_allocate_ports_is_stable_and_avoids_others(roots):
    a, b = roots("a", "b")
    settings = Settings(services={"svc": config.Service("svc", "unix:/x", guest_port=81)})
    one = Project(name="one", roots=[a], host_services=["svc"])
    assert allocate_ports(one, settings)
    one.save()
    assert not allocate_ports(one, settings)

    two = Project(name="two", roots=[b], host_services=["svc"])
    allocate_ports(two, settings)
    mine = {one.vsock_egress_port, *one.vsock_service_ports.values()}
    theirs = {two.vsock_egress_port, *two.vsock_service_ports.values()}
    assert len(theirs) == 2 and not mine & theirs

    lo, hi = user_port_range(settings)
    assert all(lo <= port <= hi for port in mine | theirs)


def test_allocate_ports_appends_and_reallocates_out_of_range(roots):
    (a,) = roots("a")
    settings = Settings(services={
        "svc1": config.Service("svc1", "unix:/x", guest_port=81),
        "svc2": config.Service("svc2", "unix:/y", guest_port=82),
    })
    p = Project(name="demo", roots=[a], host_services=["svc1"])
    allocate_ports(p, settings)
    egress, first = p.vsock_egress_port, p.vsock_service_ports["svc1"]

    p.host_services.append("svc2")
    assert allocate_ports(p, settings)
    assert p.vsock_egress_port == egress and p.vsock_service_ports["svc1"] == first
    assert "svc2" in p.vsock_service_ports

    p.vsock_egress_port = 5000  # out of per-user range
    assert allocate_ports(p, settings)
    lo, hi = user_port_range(settings)
    assert lo <= p.vsock_egress_port <= hi


# -- Template / Settings -----------------------------------------------------


def test_shipped_templates_load():
    assert Template.load("ubuntu").name == "ubuntu"
    nixos = Template.load("nixos")
    assert nixos.declarative_units


def test_template_unknown_key(tmp_path, monkeypatch):
    d = config.TEMPLATES_DIR / "t"
    d.mkdir(parents=True)
    (d / "provision.sh").write_text("")
    (d / "template.toml").write_text('sorce_image = "x"\n')
    with pytest.raises(ConfigError, match="unknown key.*sorce_image"):
        Template.load("t")


def _write_settings(text: str) -> None:
    config.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    (config.CONFIG_DIR / "config.toml").write_text(text)


def test_settings_services():
    _write_settings(
        '[services.llama]\nconnect = "unix:/run/l.sock"\nguest_port = 8081\n'
        '[services.reg]\nconnect = "127.0.0.1:5000"\nhost = "registry.host"\n'
    )
    s = Settings.load()
    assert s.services["llama"].is_direct and s.services["llama"].unix_path == "/run/l.sock"
    assert s.services["reg"].tcp == ("127.0.0.1", 5000)


@pytest.mark.parametrize("spec, match", [
    ('host = "x"', "missing 'connect'"),
    ('connect = "1.2.3.4:5"', "exactly one of"),
    ('connect = "1.2.3.4:5"\nhost = "x"\nguest_port = 1', "exactly one of"),
    ('connect = "unix:/x"\nhost = "x"', "proxy cannot target"),
])
def test_settings_service_validation(spec, match):
    _write_settings(f"[services.s]\n{spec}\n")
    with pytest.raises(ConfigError, match=match):
        Settings.load()


# -- review findings ---------------------------------------------------------


@pytest.mark.parametrize("key", ["name", "roots"])
def test_name_or_roots_in_the_file_is_unknown_not_a_crash(roots, key):
    (a,) = roots("a")
    _write_project("demo", f'paths = ["{a}"]\n{key} = "x"\n')
    p = Project.load("demo")
    assert p.name == "demo" and p.roots == [a]
    assert any(f"unknown key(s) {key}" in x for x in p.problems())
    assert [q.name for q in Project.all()] == ["demo"]


@pytest.mark.parametrize("line, match", [
    ('hidden = ".env"', "'hidden' must be a list"),
    ('reference = "/srv/x"', "'reference' must be a list"),
    ("expose = 8080", "'expose' must be a list"),
    ("hidden = [1]", "'hidden' must be a list of strings"),
    ("memory = [1]", "'memory' must be a string"),
    ('hostnames = "x"', "'hostnames' must be a table"),
])
def test_wrong_types_are_refused(roots, line, match):
    (a,) = roots("a")
    _write_project("demo", f'paths = ["{a}"]\n{line}\n')
    with pytest.raises(ConfigError, match=match):
        Project.load("demo")
    assert Project.unloadable()["demo"]


def test_a_number_for_a_string_setting_is_fine(roots):
    (a,) = roots("a")
    _write_project("demo", f'paths = ["{a}"]\ncpu = 4\n')
    assert Project.load("demo").cpu == "4"


def test_non_bmp_and_del_survive_a_round_trip(tmp_path):
    odd = tmp_path / "proj-\U0001f600-\x7f"
    odd.mkdir()
    p = Project(name="demo", roots=[odd], hidden=["s\U0001f512cret"])
    p.save()
    assert Project.load("demo") == p


def test_scan_reads_each_project_file_once(roots, monkeypatch):
    (a,) = roots("a")
    _write_project("good", f'paths = ["{a}"]\n')
    _write_project("bad", "paths = [\n")
    loads = []
    real = Project.load.__func__
    monkeypatch.setattr(Project, "load", classmethod(lambda cls, n: loads.append(n) or real(cls, n)))
    projects, failed = Project.scan()
    assert [p.name for p in projects] == ["good"] and set(failed) == {"bad"}
    assert sorted(loads) == ["bad", "good"]


def test_unreadable_project_files_are_reported_not_fatal(roots, tmp_path):
    (a,) = roots("a")
    _write_project("good", f'paths = ["{a}"]\n')
    secret = tmp_path / "secret"
    secret.write_text("x")
    secret.chmod(0)
    (config.PROJECTS_DIR / "shadow.toml").symlink_to(secret)   # like a link to /etc/shadow
    (config.PROJECTS_DIR / "dir.toml").mkdir()
    (config.PROJECTS_DIR / "binary.toml").write_bytes(b"\xff\xfe\x00")
    projects, failed = Project.scan()
    assert [p.name for p in projects] == ["good"]
    if os.geteuid() != 0:   # root reads a mode-0 file regardless
        assert "cannot read" in failed["shadow"]
    assert "cannot read" in failed["dir"] and "cannot read" in failed["binary"]
