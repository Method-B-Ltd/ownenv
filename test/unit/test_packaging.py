"""Debian packaging checks: sysusers, polkit, logrotate, AppArmor, triggers, and units."""

import os
import re
import shutil
import subprocess
import textwrap
import types
from pathlib import Path

import pytest

DEBIAN = Path(__file__).resolve().parents[2] / "debian"
RULE = (DEBIAN.parent / "share/proxy/50-ownenv-proxy.rules").read_text()


def test_sysusers_and_polkit_declare_ownenv_group():
    for pkg in ("ownenv-proxy", "ownenv-cache"):
        assert (DEBIAN / f"{pkg}.postinst").read_text().count("#DEBHELPER#") == 1
        assert "g ownenv - -" in (DEBIAN / f"{pkg}.sysusers").read_text()
    assert 'isInGroup("ownenv")' in RULE


def test_cache_triggers_reload_when_modules_change():
    triggers = (DEBIAN / "ownenv-cache.triggers").read_text()
    assert "interest-noawait /usr/share/ownenv/modules" in triggers
    postinst = (DEBIAN / "ownenv-cache.postinst").read_text()
    assert '"$1" = triggered' in postinst and "try-reload-or-restart ownenv-cache.service" in postinst


# -- logrotate ---------------------------------------------------------------

def _postrotate() -> str:
    text = (DEBIAN / "ownenv-cache.logrotate").read_text()
    return text[text.index("postrotate\n") + len("postrotate\n"):text.index("endscript")]


@pytest.mark.parametrize("active, kill_rc, want_rc, want_kill", [
    (0, 0, 0, True),     # running: signalled
    (3, 0, 0, False),    # stopped: nothing to reopen, nothing to report
    (0, 1, 1, True),     # running but the signal failed: logrotate must hear of it
])
def test_postrotate_signals_squid_and_does_not_hide_a_failure(tmp_path, active, kill_rc,
                                                              want_rc, want_kill):
    """A silenced failure would leave Squid writing to a renamed, later
    deleted log. Run against a stand-in systemctl."""
    calls = tmp_path / "calls"
    stub = tmp_path / "systemctl"
    stub.write_text(textwrap.dedent(f"""\
        #!/bin/sh
        echo "$*" >> {calls}
        case $1 in is-active) exit {active};; kill) exit {kill_rc};; esac
        exit 99
        """))
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    rc = subprocess.run(["sh", "-ec", _postrotate()], env=env).returncode
    assert rc == want_rc
    killed = [c for c in calls.read_text().splitlines() if c.startswith("kill ")]
    assert killed == (["kill --signal=USR1 --kill-whom=main ownenv-cache.service"] if want_kill else [])


# -- AppArmor: on by default, never in the way of installing or starting ------

def _script_function(debian_dir: Path, script: str, name: str) -> str:
    text = (debian_dir / script).read_text()
    start = text.index(f"{name}() {{")
    return text[start:text.index("\n}\n", start) + 3]


def _aa_harness(tmp_path: Path, debian_dir: Path, postinst: str, link_name: str):
    """A root for ownenv_apparmor: apparmor.d, the kernel switch, and a stand-in parser."""
    root = tmp_path / "root"
    (root / "etc/apparmor.d").mkdir(parents=True)
    (root / "sys/module/apparmor/parameters").mkdir(parents=True)
    (root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")
    (root / "run/systemd/system").mkdir(parents=True)          # a booted system
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    calls = tmp_path / "calls"

    def parser(rc=0):
        p = bin_ / "apparmor_parser"
        p.write_text(f'#!/bin/sh\necho "$*" >> {calls}\n'
                     + ('echo "AppArmor parser error: bad rule" >&2\n' if rc else "")
                     + f"exit {rc}\n")
        p.chmod(0o755)

    def run(path_has_parser=True):
        path = f"{bin_}:/usr/bin:/bin" if path_has_parser else "/usr/bin:/bin"
        if not path_has_parser:
            (bin_ / "apparmor_parser").unlink(missing_ok=True)
        script = (
            _script_function(debian_dir, postinst, "ownenv_live_kernel")
            + _script_function(debian_dir, postinst, "ownenv_apparmor")
            + f'ownenv_apparmor "{root}"\n'
        )
        return subprocess.run(["sh", "-ec", script], env={"PATH": path},
                              capture_output=True, text=True)

    link = root / "etc/apparmor.d" / link_name
    loads = lambda: calls.read_text().splitlines() if calls.exists() else []  # noqa: E731
    return types.SimpleNamespace(root=root, parser=parser, run=run, link=link, loads=loads)


@pytest.fixture
def aa(tmp_path):
    return _aa_harness(tmp_path, DEBIAN, "ownenv-cache.postinst", "ownenv-cache")


PROFILE = "/usr/share/ownenv/cache/apparmor-ownenv-cache"


def test_postinst_links_and_loads_the_profile(aa):
    aa.parser()
    r = aa.run()
    assert r.returncode == 0 and r.stdout == r.stderr == ""
    assert os.readlink(aa.link) == PROFILE
    assert aa.loads() == [f"-r -W {aa.link}"]
    # An upgrade: the same link, loaded again (the new profile, before the restart).
    assert aa.run().returncode == 0 and len(aa.loads()) == 2


def test_postinst_never_loads_into_a_kernel_that_is_not_this_systems(aa):
    """A chroot or image build (no booted systemd) or a container: the link,
    which apparmor.service loads at boot, but no load -- that would be the
    host's kernel, under the host's own ownenv-cache."""
    import shutil
    aa.parser()
    shutil.rmtree(aa.root / "run/systemd/system")
    r = aa.run()
    assert r.returncode == 0 and r.stderr == "" and aa.loads() == []
    assert r.stdout.count("\n") == 1 and "linked but not loaded" in r.stdout
    assert os.readlink(aa.link) == PROFILE
    (aa.root / "run/systemd/system").mkdir()
    (aa.root / "run/systemd/container").write_text("lxc\n")
    r = aa.run()
    assert "linked but not loaded" in r.stdout and aa.loads() == []


def test_postrm_changes_the_kernel_only_on_the_live_system():
    def body(name, pkg):
        text = (DEBIAN / pkg).read_text()
        start = text.index(f"{name}() {{")
        return text[start:text.index("\n}\n", start) + 3]
    # One function, the same in both scripts, so they cannot drift apart.
    assert body("ownenv_live_kernel", "ownenv-cache.postinst") == \
        body("ownenv_live_kernel", "ownenv-cache.postrm")
    postrm = (DEBIAN / "ownenv-cache.postrm").read_text()
    for cmd, kind in (("nft delete table", "nft"), ("apparmor_parser -R", "apparmor")):
        line = postrm[:postrm.index(cmd)].rsplit("\n    if ", 1)[1].split("\n", 1)[0]
        assert f'ownenv_live_kernel "" {kind}' in line, line
    postinst = (DEBIAN / "ownenv-cache.postinst").read_text()
    assert postinst.count("apparmor_parser -r") == 1
    assert postinst.index('ownenv_live_kernel "$root" apparmor') < postinst.index("apparmor_parser -r")


def test_postinst_without_apparmor_in_the_kernel_skips_with_one_line(aa):
    aa.parser()
    (aa.root / "sys/module/apparmor/parameters/enabled").write_text("N\n")
    r = aa.run()
    assert r.returncode == 0 and r.stderr == ""
    assert r.stdout.count("\n") == 1 and "not enabled in this kernel" in r.stdout
    assert aa.loads() == []
    # Linked anyway, so turning AppArmor on later loads it at boot.
    assert os.readlink(aa.link) == PROFILE
    # No AppArmor module at all.
    (aa.root / "sys/module/apparmor/parameters/enabled").unlink()
    assert "not enabled in this kernel" in aa.run().stdout and aa.loads() == []


def test_postinst_without_the_tools_skips_with_one_line(aa):
    import shutil
    shutil.rmtree(aa.root / "etc/apparmor.d")      # the apparmor package is not installed
    r = aa.run(path_has_parser=False)
    assert r.returncode == 0 and r.stdout.count("\n") == 1 and "apt install apparmor" in r.stdout
    assert not aa.link.exists() and not aa.link.is_symlink()


def test_postinst_leaves_an_admins_disable_alone(aa):
    aa.parser()
    (aa.root / "etc/apparmor.d/disable").mkdir()
    (aa.root / "etc/apparmor.d/disable/ownenv-cache").symlink_to("/etc/apparmor.d/ownenv-cache")
    r = aa.run()
    assert r.returncode == 0 and "disabled by an admin" in r.stdout and aa.loads() == []


def test_a_profile_that_fails_to_load_does_not_fail_the_install(aa):
    aa.parser(rc=1)
    r = aa.run()
    assert r.returncode == 0
    assert "bad rule" in r.stderr and "did not load" in r.stderr and "ownenv cache status" in r.stderr


def test_postinst_keeps_an_admins_own_profile_file(aa):
    aa.parser()
    aa.link.write_text("profile ownenv-cache { }\n")
    assert aa.run().returncode == 0
    assert not aa.link.is_symlink() and aa.link.read_text() == "profile ownenv-cache { }\n"
    assert aa.loads() == [f"-r -W {aa.link}"]


def test_postinst_order_and_postrm_unload():
    text = (DEBIAN / "ownenv-cache.postinst").read_text()
    # Loaded before debhelper's snippet restarts the unit under it, on configure.
    assert text.index("    ownenv_apparmor\n") < text.index("\n#DEBHELPER#\n")
    postrm = (DEBIAN / "ownenv-cache.postrm").read_text()
    remove = postrm[postrm.index('"$1" = remove'):postrm.index('"$1" = purge')]
    assert "apparmor_parser -R" in remove and "rm -f /etc/apparmor.d/ownenv-cache" in remove
    purge = postrm[postrm.index('"$1" = purge'):]
    assert "rm -f /etc/apparmor.d/disable/ownenv-cache" in purge


def test_session_unit_outlasts_what_prepare_itself_allows():
    """TimeoutStartSec must exceed session-prepare's own agent wait budget."""
    from ownenv.config import AGENT_WAIT_S, SESSION_START_TIMEOUT_S
    from ownenv.setup import SESSION_UNIT

    assert SESSION_START_TIMEOUT_S > AGENT_WAIT_S, (
        "the unit would kill session-prepare before prepare gives up on the agent"
    )
    unit = SESSION_UNIT.format(bin="/usr/bin/ownenv",
                               start_timeout=SESSION_START_TIMEOUT_S)
    assert f"TimeoutStartSec={SESSION_START_TIMEOUT_S}" in unit, (
        "the unit must carry an explicit start timeout, not inherit systemd's 90s"
    )


def test_stale_guest_binary_is_refused_before_it_bricks_the_vm(tmp_path):
    """Refuse pushing an ownenv-guest binary missing required subcommands."""
    from ownenv.image import _check_guest_binary
    from ownenv.vmm import VmmError

    old = tmp_path / "old-guest"
    old.write_text("#!/bin/sh\necho 'ownenv-guest forward ...' >&2\n")
    old.chmod(0o755)
    try:
        _check_guest_binary(old)
    except VmmError as exc:
        assert "agent" in str(exc), exc
    else:
        raise AssertionError("a guest binary with no `agent` verb must be refused")

    current = tmp_path / "current-guest"
    current.write_text("#!/bin/sh\nprintf 'ownenv-guest agent\\nownenv-guest forward\\n' >&2\n")
    current.chmod(0o755)
    _check_guest_binary(current)  # must not raise


def test_the_deb_renders_units_the_same_way_setup_does():
    """Both `ownenv setup` and `debian/rules` render units through `render_units()`."""
    from pathlib import Path

    from ownenv.setup import render_units

    rendered = render_units("/usr/bin/ownenv")
    assert set(rendered) == {"ownenv@.service"}
    for text in rendered.values():
        assert "/usr/bin/ownenv" in text
        assert "{" not in text.replace("${", ""), "an unfilled placeholder is left"

    rules = Path(__file__).resolve().parents[2] / "debian" / "rules"
    body = rules.read_text()
    assert "render-units" in body, "debian/rules must use the shared renderer script"
    assert "SESSION_UNIT.format" not in body, (
        "formatting the template in debian/rules is the drift this prevents"
    )


def test_the_deb_renders_bash_completion_the_same_way_setup_does(tmp_path):
    """Both `ownenv setup` and `debian/rules` render bash completion via `render_bash()`."""
    from ownenv.completion import render_bash

    renderer = DEBIAN / "render-completion"
    assert os.access(renderer, os.X_OK), "debian/render-completion must be executable"

    out = tmp_path / "ownenv"
    env = {**os.environ, "PYTHONPATH": str(DEBIAN.parent / "src")}
    subprocess.run([str(renderer), "/usr/share/ownenv", str(out)], env=env, check=True)
    assert out.read_text() == render_bash("/usr/share/ownenv")
    assert (out.stat().st_mode & 0o777) == 0o644
    assert not out.read_text().startswith("#!")

    rules = (DEBIAN / "rules").read_text()
    assert "render-completion" in rules, "debian/rules must use the shared completion renderer"
    install = (DEBIAN / "ownenv.install").read_text()
    assert "debian/generated/ownenv usr/share/bash-completion/completions/" in install


def test_rm_and_clean_can_reach_the_build_vm():
    """`ownenv rm` and `ownenv clean` handle `ownenv-build` without a project config."""
    import inspect

    from ownenv import cli

    rm = inspect.getsource(cli.cmd_rm)
    assert "BUILD_INSTANCE" in rm, "rm must honour the name the build advertises"
    assert rm.index("BUILD_INSTANCE") < rm.index("_resolve("), (
        "the build VM must be handled before _resolve rejects it"
    )
    assert "BUILD_INSTANCE" in inspect.getsource(cli.cmd_clean), (
        "clean is where people look for something still running"
    )


def test_ownenv_package_declares_image_and_seed_runtime_dependencies():
    """`Package: ownenv` must declare dosfstools, mtools, and qemu-utils."""
    control = (DEBIAN / "control").read_text()
    stanzas = [s for s in control.split("\n\n") if s.startswith("Package: ownenv\n")]
    assert len(stanzas) == 1
    stanza = stanzas[0]
    depends = stanza[stanza.index("Depends:"):stanza.index("Description:")]
    for dep in ("dosfstools", "mtools", "openssl", "qemu-utils"):
        assert f"\n {dep}," in depends, f"Package: ownenv missing Depends entry for {dep}"


def test_dev_version_stamps_unreleased_and_post_tag_commits(tmp_path):
    """dev-version uses ~git before release, exact version on the tag, +git after."""
    if not (shutil.which("git") and shutil.which("dpkg-parsechangelog")):
        pytest.skip("needs git and dpkg-parsechangelog")
    repo = tmp_path / "repo"
    repo.mkdir()
    git = lambda *a: subprocess.check_output(["git", "-C", str(repo), *a], text=True).strip()  # noqa: E731
    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    (repo / "f").write_text("1\n")
    git("add", "f")
    git("commit", "-q", "-m", "v0.1.0")
    c_rel = git("rev-parse", "HEAD")
    git("tag", "v0.1.0")

    (repo / "f").write_text("2\n")
    git("commit", "-q", "-am", "post")
    c_post = git("rev-parse", "HEAD")

    dev_version = DEBIAN / "dev-version"

    def run(commit, dist):
        cl = tmp_path / f"cl-{commit[:7]}-{dist}"
        cl.write_text(
            f"ownenv (0.1.0) {dist}; urgency=medium\n\n"
            f"  * Test.\n\n"
            f" -- Test <test@example.com>  Tue, 22 Dec 2026 12:00:00 +0000\n"
        )
        subprocess.run([str(dev_version), str(repo), commit, str(cl)], check=True)
        return subprocess.check_output(
            ["dpkg-parsechangelog", "-l", str(cl), "-S", "Version"], text=True,
        ).strip()

    v_pre = run(c_rel, "UNRELEASED")
    v_rel = run(c_rel, "resolute")
    v_post = run(c_post, "resolute")
    assert v_pre.startswith("0.1.0~git")
    assert v_rel == "0.1.0"
    assert v_post.startswith("0.1.0+git")
    for lo, hi in ((v_pre, v_rel), (v_rel, v_post), (v_post, "0.1.1~git0")):
        assert subprocess.run(["dpkg", "--compare-versions", lo, "lt", hi]).returncode == 0


# -- ownenv-mitmproxy AppArmor profile & maintainer scripts ------------------

MITM_DEBIAN = DEBIAN.parent / "mitmproxy/debian"
MITM_PROFILE = "/usr/share/ownenv-mitmproxy/apparmor-ownenv-mitmdump"


@pytest.fixture
def mitm_aa(tmp_path):
    return _aa_harness(tmp_path, MITM_DEBIAN, "ownenv-mitmproxy.postinst", "ownenv-mitmdump")


def test_mitm_postinst_links_loads_and_handles_opt_outs(mitm_aa):
    mitm_aa.parser()
    r = mitm_aa.run()
    assert r.returncode == 0 and r.stdout == r.stderr == ""
    assert os.readlink(mitm_aa.link) == MITM_PROFILE
    assert mitm_aa.loads() == [f"-r -W {mitm_aa.link}"]

    # Container / chroot (no booted systemd): linked but never loaded into host kernel.
    shutil.rmtree(mitm_aa.root / "run/systemd/system")
    r = mitm_aa.run()
    assert "linked but not loaded" in r.stdout and len(mitm_aa.loads()) == 1
    (mitm_aa.root / "run/systemd/system").mkdir()
    (mitm_aa.root / "run/systemd/container").write_text("lxc\n")
    r = mitm_aa.run()
    assert "linked but not loaded" in r.stdout and len(mitm_aa.loads()) == 1
    (mitm_aa.root / "run/systemd/container").unlink()

    # Admin disable link is respected.
    (mitm_aa.root / "etc/apparmor.d/disable").mkdir()
    (mitm_aa.root / "etc/apparmor.d/disable/ownenv-mitmdump").symlink_to(
        "/etc/apparmor.d/ownenv-mitmdump"
    )
    r = mitm_aa.run()
    assert "disabled by an admin" in r.stdout and len(mitm_aa.loads()) == 1
    (mitm_aa.root / "etc/apparmor.d/disable/ownenv-mitmdump").unlink()

    # Kernel AppArmor disabled -> one-line notice, no load.
    (mitm_aa.root / "sys/module/apparmor/parameters/enabled").write_text("N\n")
    r = mitm_aa.run()
    assert r.returncode == 0 and "not enabled in this kernel" in r.stdout
    (mitm_aa.root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")

    # Parser failure warns on stderr but does not fail package install.
    mitm_aa.parser(rc=1)
    r = mitm_aa.run()
    assert r.returncode == 0 and "bad rule" in r.stderr and "did not load" in r.stderr

    # Admin's own non-symlink profile file is preserved.
    mitm_aa.parser(rc=0)
    mitm_aa.link.unlink()
    mitm_aa.link.write_text("profile ownenv-mitmdump { }\n")
    assert mitm_aa.run().returncode == 0
    assert not mitm_aa.link.is_symlink() and mitm_aa.link.read_text() == "profile ownenv-mitmdump { }\n"

    # Missing apparmor package -> one-line notice, no link created.
    shutil.rmtree(mitm_aa.root / "etc/apparmor.d")
    r = mitm_aa.run(path_has_parser=False)
    assert r.returncode == 0 and "apt install apparmor" in r.stdout and not mitm_aa.link.exists()


def test_mitm_postrm_and_packaging_wiring():
    postinst = (MITM_DEBIAN / "ownenv-mitmproxy.postinst").read_text()
    assert postinst.count("#DEBHELPER#") == 1
    assert postinst.index("ownenv_apparmor\n") < postinst.index("\n#DEBHELPER#\n")

    postrm = (MITM_DEBIAN / "ownenv-mitmproxy.postrm").read_text()
    remove = postrm[postrm.index('"$1" = remove'):postrm.index('"$1" = purge')]
    assert "apparmor_parser -R" in remove and "rm -f /etc/apparmor.d/ownenv-mitmdump" in remove
    assert "&& ownenv_live_kernel;" in remove
    purge = postrm[postrm.index('"$1" = purge'):]
    assert "rm -f /etc/apparmor.d/disable/ownenv-mitmdump" in purge

    rules = (MITM_DEBIAN / "rules").read_text()
    assert "apparmor-ownenv-mitmdump" in rules and MITM_PROFILE.lstrip("/") in rules
    control = (MITM_DEBIAN / "control").read_text()
    assert "Recommends:\n apparmor," in control
    launcher = (MITM_DEBIAN / "mitmdump.in").read_text()
    assert launcher.splitlines()[0] == "#!/usr/bin/python3 -IB"

    profile = (MITM_DEBIAN / "apparmor-ownenv-mitmdump").read_text()
    assert "profile ownenv-mitmdump /usr/lib/ownenv-mitmproxy/bin/mitmdump" in profile
    assert "network unix" not in profile
    assert "/.local/state/ownenv/log/*.log rw," in profile
    assert "/.local/state/ownenv/log/*.log.1 w," in profile
    assert "deny owner @{HOME}/.local/state/ownenv/log/*.listener.log{,.1} rw," in profile
    for line in profile.splitlines():
        stripped = line.split("#", 1)[0].strip()
        assert not re.search(r"\b[rmwkal]*[iIpPuUcC]+[xX]\b", stripped), (
            f"mitmdump profile must not grant exec: {line!r}"
        )
        if "/.local/share/ownenv/ca/" in stripped:
            assert not (set("wak") & set(stripped.rsplit(None, 1)[-1])), (
                f"mitmdump profile must not grant write access to ca/: {line!r}"
            )
    parser = shutil.which("apparmor_parser", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if parser:
        r = subprocess.run(
            [parser, "-Q", "-K", str(MITM_DEBIAN / "apparmor-ownenv-mitmdump")],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr


# -- ownenv-proxy AppArmor profile & maintainer scripts ----------------------

PROXY_SHARE = DEBIAN.parent / "share/proxy"
PROXY_PROFILE = "/usr/share/ownenv/proxy/apparmor-ownenv-proxy"


@pytest.fixture
def proxy_aa(tmp_path):
    return _aa_harness(tmp_path, DEBIAN, "ownenv-proxy.postinst", "ownenv-proxy")


def test_proxy_postinst_links_loads_and_handles_opt_outs(proxy_aa):
    proxy_aa.parser()
    r = proxy_aa.run()
    assert r.returncode == 0 and r.stdout == r.stderr == ""
    assert os.readlink(proxy_aa.link) == PROXY_PROFILE
    assert proxy_aa.loads() == [f"-r -W {proxy_aa.link}"]

    # Container / chroot (no booted systemd): linked but never loaded into host kernel.
    shutil.rmtree(proxy_aa.root / "run/systemd/system")
    r = proxy_aa.run()
    assert "linked but not loaded" in r.stdout and len(proxy_aa.loads()) == 1
    (proxy_aa.root / "run/systemd/system").mkdir()
    (proxy_aa.root / "run/systemd/container").write_text("lxc\n")
    r = proxy_aa.run()
    assert "linked but not loaded" in r.stdout and len(proxy_aa.loads()) == 1
    (proxy_aa.root / "run/systemd/container").unlink()

    # Admin disable link is respected.
    (proxy_aa.root / "etc/apparmor.d/disable").mkdir()
    (proxy_aa.root / "etc/apparmor.d/disable/ownenv-proxy").symlink_to(
        "/etc/apparmor.d/ownenv-proxy"
    )
    r = proxy_aa.run()
    assert "disabled by an admin" in r.stdout and len(proxy_aa.loads()) == 1
    (proxy_aa.root / "etc/apparmor.d/disable/ownenv-proxy").unlink()

    # Kernel AppArmor disabled -> one-line notice, no load.
    (proxy_aa.root / "sys/module/apparmor/parameters/enabled").write_text("N\n")
    r = proxy_aa.run()
    assert r.returncode == 0 and "not enabled in this kernel" in r.stdout
    (proxy_aa.root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")

    # Parser failure warns on stderr but does not fail package install.
    proxy_aa.parser(rc=1)
    r = proxy_aa.run()
    assert r.returncode == 0 and "bad rule" in r.stderr and "did not load" in r.stderr

    # Admin's own non-symlink profile file is preserved.
    proxy_aa.parser(rc=0)
    proxy_aa.link.unlink()
    proxy_aa.link.write_text("profile ownenv-proxy { }\n")
    assert proxy_aa.run().returncode == 0
    assert not proxy_aa.link.is_symlink() and proxy_aa.link.read_text() == "profile ownenv-proxy { }\n"

    # Missing apparmor package -> one-line notice, no link created.
    shutil.rmtree(proxy_aa.root / "etc/apparmor.d")
    r = proxy_aa.run(path_has_parser=False)
    assert r.returncode == 0 and "apt install apparmor" in r.stdout and not proxy_aa.link.exists()


def test_proxy_postrm_and_packaging_wiring():
    # postinst and postrm carry identical copies of ownenv_live_kernel.
    assert (
        _script_function(DEBIAN, "ownenv-proxy.postinst", "ownenv_live_kernel")
        == _script_function(DEBIAN, "ownenv-proxy.postrm", "ownenv_live_kernel")
    )

    postinst = (DEBIAN / "ownenv-proxy.postinst").read_text()
    assert postinst.count("#DEBHELPER#") == 1
    assert postinst.index("ownenv_apparmor\n") < postinst.index("try-restart 'ownenv-proxy@*.service'")

    postrm = (DEBIAN / "ownenv-proxy.postrm").read_text()
    remove = postrm[postrm.index('"$1" = remove'):postrm.index('"$1" = purge')]
    assert "apparmor_parser -R" in remove and "rm -f /etc/apparmor.d/ownenv-proxy" in remove
    assert 'ownenv_live_kernel "" apparmor' in remove
    assert 'ownenv_live_kernel "" nft' in remove
    purge = postrm[postrm.index('"$1" = purge'):]
    assert "rm -f /etc/apparmor.d/disable/ownenv-proxy" in purge

    install = (DEBIAN / "ownenv-proxy.install").read_text()
    assert "share/proxy/apparmor-ownenv-proxy usr/share/ownenv/proxy/" in install
    control = (DEBIAN / "control").read_text()
    proxy_stanza = control[control.index("Package: ownenv-proxy"):control.index("Package: ownenv-cache")]
    assert "apparmor," in proxy_stanza

    unit_lines = [
        line.strip() for line in (PROXY_SHARE / "ownenv-proxy@.service").read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert "AppArmorProfile=-ownenv-proxy" in unit_lines
    assert "ProtectHome=yes" not in unit_lines  # ProtectHome hides /run/user (expose sockets)
    assert any(l.startswith("InaccessiblePaths=") and "-/home" in l and "-/root" in l for l in unit_lines)
    assert "RestrictAddressFamilies=AF_INET AF_UNIX" in unit_lines
    assert "SocketBindAllow=ipv4:tcp:443" in unit_lines
    assert "SocketBindDeny=any" in unit_lines

    profile = (PROXY_SHARE / "apparmor-ownenv-proxy").read_text()
    assert "profile ownenv-proxy flags=(attach_disconnected)" in profile
    assert "capability net_bind_service," in profile
    assert "include <abstractions/nameservice-strict>" in profile
    assert "network unix" not in profile
    assert "addr=@**," in profile
    assert "peer=(addr=@**)," in profile
    for line in profile.splitlines():
        stripped = line.split("#", 1)[0].strip()
        assert not re.search(r"\b[rmwkal]*[iIpPuUcC]+[xX]\b", stripped), (
            f"proxy profile must not grant exec: {line!r}"
        )
        assert "@{HOME}" not in stripped, f"proxy profile must not access $HOME: {line!r}"

    parser = shutil.which("apparmor_parser", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if parser:
        r = subprocess.run(
            [parser, "-Q", "-K", str(PROXY_SHARE / "apparmor-ownenv-proxy")],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr


# -- ownenv-cloud-hypervisor AppArmor profile & maintainer scripts -----------

CH_DIR = DEBIAN.parent / "cloud-hypervisor"
CH_PROFILE = "/usr/share/ownenv/cloud-hypervisor/apparmor-ownenv-cloud-hypervisor"


@pytest.fixture
def ch_aa(tmp_path):
    return _aa_harness(tmp_path, DEBIAN, "ownenv-cloud-hypervisor.postinst", "ownenv-cloud-hypervisor")


def test_ch_postinst_links_loads_and_handles_opt_outs(ch_aa):
    ch_aa.parser()
    r = ch_aa.run()
    assert r.returncode == 0 and r.stdout == r.stderr == ""
    assert os.readlink(ch_aa.link) == CH_PROFILE
    assert ch_aa.loads() == [f"-r -W {ch_aa.link}"]

    # Container / chroot (no booted systemd): linked but never loaded into host kernel.
    shutil.rmtree(ch_aa.root / "run/systemd/system")
    r = ch_aa.run()
    assert "linked but not loaded" in r.stdout and len(ch_aa.loads()) == 1
    (ch_aa.root / "run/systemd/system").mkdir()
    (ch_aa.root / "run/systemd/container").write_text("lxc\n")
    r = ch_aa.run()
    assert "linked but not loaded" in r.stdout and len(ch_aa.loads()) == 1
    (ch_aa.root / "run/systemd/container").unlink()

    # Admin disable link is respected.
    (ch_aa.root / "etc/apparmor.d/disable").mkdir()
    (ch_aa.root / "etc/apparmor.d/disable/ownenv-cloud-hypervisor").symlink_to(
        "/etc/apparmor.d/ownenv-cloud-hypervisor"
    )
    r = ch_aa.run()
    assert "disabled by an admin" in r.stdout and len(ch_aa.loads()) == 1
    (ch_aa.root / "etc/apparmor.d/disable/ownenv-cloud-hypervisor").unlink()

    # Kernel AppArmor disabled -> one-line notice, no load.
    (ch_aa.root / "sys/module/apparmor/parameters/enabled").write_text("N\n")
    r = ch_aa.run()
    assert r.returncode == 0 and "not enabled in this kernel" in r.stdout and len(ch_aa.loads()) == 1
    (ch_aa.root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")

    # Parser failure warns on stderr but does not fail package install.
    ch_aa.parser(rc=1)
    r = ch_aa.run()
    assert r.returncode == 0 and "bad rule" in r.stderr and "did not load" in r.stderr and len(ch_aa.loads()) == 2

    # Admin's own non-symlink profile file is preserved.
    ch_aa.parser(rc=0)
    ch_aa.link.unlink()
    ch_aa.link.write_text("profile ownenv-cloud-hypervisor { }\n")
    assert ch_aa.run().returncode == 0
    assert not ch_aa.link.is_symlink() and ch_aa.link.read_text() == "profile ownenv-cloud-hypervisor { }\n"

    # Missing apparmor package -> one-line notice, no link created.
    shutil.rmtree(ch_aa.root / "etc/apparmor.d")
    r = ch_aa.run(path_has_parser=False)
    assert r.returncode == 0 and "apt install apparmor" in r.stdout and not ch_aa.link.exists()


def test_ch_postrm_and_packaging_wiring():
    from ownenv.vmm.ch import _CH_HARDENING

    assert (
        _script_function(DEBIAN, "ownenv-cloud-hypervisor.postinst", "ownenv_live_kernel")
        == _script_function(DEBIAN, "ownenv-cloud-hypervisor.postrm", "ownenv_live_kernel")
    )

    postinst = (DEBIAN / "ownenv-cloud-hypervisor.postinst").read_text()
    assert postinst.count("#DEBHELPER#") == 1
    assert postinst.index("ownenv_apparmor\n") < postinst.index("\n#DEBHELPER#\n")

    postrm = (DEBIAN / "ownenv-cloud-hypervisor.postrm").read_text()
    remove = postrm[postrm.index('"$1" = remove'):postrm.index('"$1" = purge')]
    assert "apparmor_parser -R" in remove and "rm -f /etc/apparmor.d/ownenv-cloud-hypervisor" in remove
    assert "&& ownenv_live_kernel;" in remove
    purge = postrm[postrm.index('"$1" = purge'):]
    assert "rm -f /etc/apparmor.d/disable/ownenv-cloud-hypervisor" in purge

    install = (DEBIAN / "ownenv-cloud-hypervisor.install").read_text()
    assert "cloud-hypervisor/apparmor-ownenv-cloud-hypervisor usr/share/ownenv/cloud-hypervisor/" in install
    stanzas = (DEBIAN / "control").read_text().split("\n\n")
    ch_stanza = next(s for s in stanzas if s.startswith("Package: ownenv-cloud-hypervisor\n"))
    assert "apparmor," in ch_stanza

    for expected in (
        "NoNewPrivileges=yes",
        "UMask=0077",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "MemoryDenyWriteExecute=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "SystemCallArchitectures=native",
        "RestrictSUIDSGID=yes",
        "LimitCORE=0",
    ):
        assert expected in _CH_HARDENING

    profile = (CH_DIR / "apparmor-ownenv-cloud-hypervisor").read_text()
    assert "profile ownenv-cloud-hypervisor /usr/lib/ownenv/cloud-hypervisor" in profile
    assert "network inet" not in profile
    assert "network unix" not in profile
    assert "addr=@**," in profile
    assert "peer=(addr=@**)," in profile
    assert "serial.log" not in profile
    assert "@{PROC}/@{pid}/task/**" not in profile
    for line in profile.splitlines():
        stripped = line.split("#", 1)[0].strip()
        assert not re.search(r"\b[rmwkal]*[iIpPuUcC]+[xX]\b", stripped), (
            f"cloud-hypervisor profile must not grant exec: {line!r}"
        )
        if not stripped.startswith("deny ") and (
            "/ch/base/" in stripped or "seed" in stripped or "CLOUDHV.fd" in stripped
        ):
            assert not (set("wa") & set(stripped.rsplit(None, 1)[-1])), (
                f"cloud-hypervisor profile must keep base/seed/firmware read-only: {line!r}"
            )

    parser = shutil.which("apparmor_parser", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if parser:
        r = subprocess.run(
            [parser, "-Q", "-K", str(CH_DIR / "apparmor-ownenv-cloud-hypervisor")],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr


# -- ownenv-virtiofsd AppArmor profile & maintainer scripts ------------------

VFSD_DIR = DEBIAN.parent / "virtiofsd"
VFSD_PROFILE = "/usr/share/ownenv/virtiofsd/apparmor-ownenv-virtiofsd"


@pytest.fixture
def vfsd_aa(tmp_path):
    return _aa_harness(tmp_path, DEBIAN, "ownenv-virtiofsd.postinst", "ownenv-virtiofsd")


def test_virtiofsd_postinst_links_loads_and_handles_opt_outs(vfsd_aa):
    vfsd_aa.parser()
    r = vfsd_aa.run()
    assert r.returncode == 0 and r.stdout == r.stderr == ""
    assert os.readlink(vfsd_aa.link) == VFSD_PROFILE
    assert vfsd_aa.loads() == [f"-r -W {vfsd_aa.link}"]

    # Container / chroot (no booted systemd): linked but never loaded into host kernel.
    shutil.rmtree(vfsd_aa.root / "run/systemd/system")
    r = vfsd_aa.run()
    assert "linked but not loaded" in r.stdout and len(vfsd_aa.loads()) == 1
    (vfsd_aa.root / "run/systemd/system").mkdir()
    (vfsd_aa.root / "run/systemd/container").write_text("lxc\n")
    r = vfsd_aa.run()
    assert "linked but not loaded" in r.stdout and len(vfsd_aa.loads()) == 1
    (vfsd_aa.root / "run/systemd/container").unlink()

    # Admin disable link is respected.
    (vfsd_aa.root / "etc/apparmor.d/disable").mkdir()
    (vfsd_aa.root / "etc/apparmor.d/disable/ownenv-virtiofsd").symlink_to(
        "/etc/apparmor.d/ownenv-virtiofsd"
    )
    r = vfsd_aa.run()
    assert "disabled by an admin" in r.stdout and len(vfsd_aa.loads()) == 1
    (vfsd_aa.root / "etc/apparmor.d/disable/ownenv-virtiofsd").unlink()

    # Kernel AppArmor disabled -> one-line notice, no load.
    (vfsd_aa.root / "sys/module/apparmor/parameters/enabled").write_text("N\n")
    r = vfsd_aa.run()
    assert r.returncode == 0 and "not enabled in this kernel" in r.stdout and len(vfsd_aa.loads()) == 1
    (vfsd_aa.root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")

    # Parser failure warns on stderr but does not fail package install.
    vfsd_aa.parser(rc=1)
    r = vfsd_aa.run()
    assert r.returncode == 0 and "bad rule" in r.stderr and "did not load" in r.stderr and len(vfsd_aa.loads()) == 2

    # Admin's own non-symlink profile file is preserved.
    vfsd_aa.parser(rc=0)
    vfsd_aa.link.unlink()
    vfsd_aa.link.write_text("profile ownenv-virtiofsd { }\n")
    assert vfsd_aa.run().returncode == 0
    assert not vfsd_aa.link.is_symlink() and vfsd_aa.link.read_text() == "profile ownenv-virtiofsd { }\n"

    # Missing apparmor package -> one-line notice, no link created.
    shutil.rmtree(vfsd_aa.root / "etc/apparmor.d")
    r = vfsd_aa.run(path_has_parser=False)
    assert r.returncode == 0 and "apt install apparmor" in r.stdout and not vfsd_aa.link.exists()


def test_virtiofsd_postrm_and_packaging_wiring():
    from ownenv.vmm.ch import _VIRTIOFSD_HARDENING

    assert (
        _script_function(DEBIAN, "ownenv-virtiofsd.postinst", "ownenv_live_kernel")
        == _script_function(DEBIAN, "ownenv-virtiofsd.postrm", "ownenv_live_kernel")
    )

    postinst = (DEBIAN / "ownenv-virtiofsd.postinst").read_text()
    assert postinst.count("#DEBHELPER#") == 1
    assert postinst.index("ownenv_apparmor\n") < postinst.index("\n#DEBHELPER#\n")

    postrm = (DEBIAN / "ownenv-virtiofsd.postrm").read_text()
    remove = postrm[postrm.index('"$1" = remove'):postrm.index('"$1" = purge')]
    assert "apparmor_parser -R" in remove and "rm -f /etc/apparmor.d/ownenv-virtiofsd" in remove
    assert "&& ownenv_live_kernel;" in remove
    purge = postrm[postrm.index('"$1" = purge'):]
    assert "rm -f /etc/apparmor.d/disable/ownenv-virtiofsd" in purge

    install = (DEBIAN / "ownenv-virtiofsd.install").read_text()
    assert "virtiofsd/apparmor-ownenv-virtiofsd usr/share/ownenv/virtiofsd/" in install
    stanzas = (DEBIAN / "control").read_text().split("\n\n")
    vfsd_stanza = next(s for s in stanzas if s.startswith("Package: ownenv-virtiofsd\n"))
    assert "apparmor," in vfsd_stanza

    for expected in (
        "NoNewPrivileges=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "MemoryDenyWriteExecute=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "SystemCallArchitectures=native",
        "RestrictSUIDSGID=yes",
        "LimitCORE=0",
    ):
        assert expected in _VIRTIOFSD_HARDENING
    assert "UMask=0077" not in _VIRTIOFSD_HARDENING

    profile = (VFSD_DIR / "apparmor-ownenv-virtiofsd").read_text()
    assert "profile ownenv-virtiofsd /usr/lib/ownenv/virtiofsd" in profile
    assert "userns," in profile
    assert "network inet" not in profile
    assert "network unix" not in profile
    assert "addr=@**," in profile
    assert "peer=(addr=@**)," in profile
    assert "deny /dev/kvm rwkl," in profile
    assert "deny @{HOME}/.local/share/ownenv/{ch,ca}{,/**} rwkl," in profile
    assert "deny mount -> /run/user/*/ownenv-ch{,/**}," in profile
    assert "deny pivot_root @{HOME}/" in profile
    for line in profile.splitlines():
        stripped = line.split("#", 1)[0].strip()
        assert not re.search(r"\b[rmwkal]*[iIpPuUcC]+[xX]\b", stripped), (
            f"virtiofsd profile must not grant exec: {line!r}"
        )

    parser = shutil.which("apparmor_parser", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if parser:
        r = subprocess.run(
            [parser, "-Q", "-K", str(VFSD_DIR / "apparmor-ownenv-virtiofsd")],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr


# -- ownenv-vsock AppArmor profile & maintainer scripts ----------------------

VSOCK_DIR = DEBIAN.parent / "share" / "vsock"
VSOCK_PROFILE = "/usr/share/ownenv/vsock/apparmor-ownenv-vsock"


@pytest.fixture
def vsock_aa(tmp_path):
    return _aa_harness(tmp_path, DEBIAN, "ownenv.postinst", "ownenv-vsock")


def test_ownenv_postinst_links_loads_and_handles_opt_outs(vsock_aa):
    vsock_aa.parser()
    r = vsock_aa.run()
    assert r.returncode == 0 and r.stdout == r.stderr == ""
    assert os.readlink(vsock_aa.link) == VSOCK_PROFILE
    assert vsock_aa.loads() == [f"-r -W {vsock_aa.link}"]

    # Container / chroot (no booted systemd): linked but never loaded into host kernel.
    shutil.rmtree(vsock_aa.root / "run/systemd/system")
    r = vsock_aa.run()
    assert "linked but not loaded" in r.stdout and len(vsock_aa.loads()) == 1
    (vsock_aa.root / "run/systemd/system").mkdir()
    (vsock_aa.root / "run/systemd/container").write_text("lxc\n")
    r = vsock_aa.run()
    assert "linked but not loaded" in r.stdout and len(vsock_aa.loads()) == 1
    (vsock_aa.root / "run/systemd/container").unlink()

    # Admin disable link is respected.
    (vsock_aa.root / "etc/apparmor.d/disable").mkdir()
    (vsock_aa.root / "etc/apparmor.d/disable/ownenv-vsock").symlink_to(
        "/etc/apparmor.d/ownenv-vsock"
    )
    r = vsock_aa.run()
    assert "disabled by an admin" in r.stdout and len(vsock_aa.loads()) == 1
    (vsock_aa.root / "etc/apparmor.d/disable/ownenv-vsock").unlink()

    # Kernel AppArmor disabled -> one-line notice, no load.
    (vsock_aa.root / "sys/module/apparmor/parameters/enabled").write_text("N\n")
    r = vsock_aa.run()
    assert r.returncode == 0 and "not enabled in this kernel" in r.stdout and len(vsock_aa.loads()) == 1
    (vsock_aa.root / "sys/module/apparmor/parameters/enabled").write_text("Y\n")

    # Parser failure warns on stderr but does not fail package install.
    vsock_aa.parser(rc=1)
    r = vsock_aa.run()
    assert r.returncode == 0 and "bad rule" in r.stderr and "did not load" in r.stderr and len(vsock_aa.loads()) == 2

    # Admin's own non-symlink profile file is preserved.
    vsock_aa.parser(rc=0)
    vsock_aa.link.unlink()
    vsock_aa.link.write_text("profile ownenv-vsock { }\n")
    assert vsock_aa.run().returncode == 0
    assert not vsock_aa.link.is_symlink() and vsock_aa.link.read_text() == "profile ownenv-vsock { }\n"

    # Missing apparmor package -> one-line notice, no link created.
    shutil.rmtree(vsock_aa.root / "etc/apparmor.d")
    r = vsock_aa.run(path_has_parser=False)
    assert r.returncode == 0 and "apt install apparmor" in r.stdout and not vsock_aa.link.exists()


def test_ownenv_postrm_and_packaging_wiring():
    from ownenv.egress import _VSOCK_HARDENING

    assert (
        _script_function(DEBIAN, "ownenv.postinst", "ownenv_live_kernel")
        == _script_function(DEBIAN, "ownenv.postrm", "ownenv_live_kernel")
    )

    postinst = (DEBIAN / "ownenv.postinst").read_text()
    assert postinst.count("#DEBHELPER#") == 1
    assert postinst.index("ownenv_apparmor\n") < postinst.index("\n#DEBHELPER#\n")

    postrm = (DEBIAN / "ownenv.postrm").read_text()
    remove = postrm[postrm.index('"$1" = remove'):postrm.index('"$1" = purge')]
    assert "apparmor_parser -R" in remove and "rm -f /etc/apparmor.d/ownenv-vsock" in remove
    assert "&& ownenv_live_kernel;" in remove
    purge = postrm[postrm.index('"$1" = purge'):]
    assert "rm -f /etc/apparmor.d/disable/ownenv-vsock" in purge

    install = (DEBIAN / "ownenv.install").read_text()
    assert "share/vsock usr/share/ownenv/" in install
    stanzas = (DEBIAN / "control").read_text().split("\n\n")
    ownenv_stanza = next(s for s in stanzas if s.startswith("Package: ownenv\n"))
    assert "apparmor," in ownenv_stanza

    for expected in (
        "NoNewPrivileges=yes",
        "UMask=0077",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "MemoryDenyWriteExecute=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "SystemCallArchitectures=native",
        "RestrictSUIDSGID=yes",
        "LimitCORE=0",
    ):
        assert expected in _VSOCK_HARDENING

    profile = (VSOCK_DIR / "apparmor-ownenv-vsock").read_text()
    rules = "\n".join(line.split("#", 1)[0] for line in profile.splitlines())
    assert "profile ownenv-vsock /usr/bin/ownenv-vsock" in rules
    assert "abstractions/nameservice-strict" in rules
    assert "abstractions/nameservice>" not in rules
    assert "network unix" not in rules
    assert "dgram" not in rules
    assert "netlink" not in rules
    assert "addr=@**," in rules
    assert "peer=(addr=@**)," in rules
    assert "/run/** rw," in rules
    assert "/tmp/** rw," in rules
    assert "owner @{HOME}/** rw," in rules
    assert "deny /dev/kvm" not in rules
    for denied in (
        "deny @{HOME}/.Private{,/**} mrwklx,",
        "deny @{HOMEDIRS}/.ecryptfs/*/.Private{,/**} mrwklx,",
        "deny @{HOME}/.local/share/ownenv{,/**} rw,",
        "deny @{HOME}/.config/ownenv{,/**} rw,",
        "deny /run/user/*/ownenv/*/{session.json,shell.*,.expose.secret.*} rw,",
        "deny /run/user/*/ownenv/*/expose.secret w,",
        "deny /run/user/*/ownenv-ch/*/{api.sock,",
        "ownenv-proxy-conf",
        "1Password*",
    ):
        assert denied in rules, f"ownenv-vsock profile missing explicit deny {denied!r}"
    for line in profile.splitlines():
        stripped = line.split("#", 1)[0].strip()
        assert not re.search(r"\b[rmwkal]*[iIpPuUcC]+[xX]\b", stripped), (
            f"ownenv-vsock profile must not grant exec: {line!r}"
        )

    parser = shutil.which("apparmor_parser", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if parser:
        r = subprocess.run(
            [parser, "-Q", "-K", str(VSOCK_DIR / "apparmor-ownenv-vsock")],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
