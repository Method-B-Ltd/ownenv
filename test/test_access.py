"""The `ownenv` group and /dev/kvm gate (ownenv.access) and which commands it guards."""

import grp
import pwd
import types

import pytest

from ownenv import access, cache, cli, config, systemd

ME = pwd.struct_passwd(("alice", "x", 1000, 1000, "", "/home/alice", "/bin/sh"))


@pytest.fixture
def host(monkeypatch):
    """A host with an ownenv group (gid 980) and a kvm-owned /dev/kvm (gid 990, 0660),
    and alice in neither."""
    groups = {"ownenv": [980, []], "kvm": [990, []]}
    state = types.SimpleNamespace(groups=groups, process={1000}, manager=None,
                                  kvm=types.SimpleNamespace(st_uid=0, st_gid=990, st_mode=0o20660),
                                  acl=False)
    real_stat, real_access = access.os.stat, access.os.access

    def stat(path, *a, **k):
        if path != access.KVM:
            return real_stat(path, *a, **k)
        if state.kvm is None:
            raise FileNotFoundError(path)
        return state.kvm

    def os_access(path, mode, *a, **k):
        if path != access.KVM:
            return real_access(path, mode, *a, **k)
        st = state.kvm
        return bool(state.acl or st.st_mode & 0o006 == 0o006
                    or (st.st_gid in state.process and st.st_mode & 0o060 == 0o060))
    monkeypatch.setattr(access.os, "stat", stat)
    monkeypatch.setattr(access.os, "access", os_access)

    def getgrnam(name):
        if name not in groups:
            raise KeyError(name)
        gid, mem = groups[name]
        return grp.struct_group((name, "x", gid, mem))
    monkeypatch.setattr(access.grp, "getgrnam", getgrnam)
    monkeypatch.setattr(access.pwd, "getpwuid", lambda uid: ME)
    monkeypatch.setattr(access.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(access.os, "getuid", lambda: 1000)
    monkeypatch.setattr(access.os, "getegid", lambda: 1000)
    monkeypatch.setattr(access.os, "getgroups", lambda: sorted(state.process))
    monkeypatch.setattr(access, "manager_groups", lambda uid=None: state.manager)
    return state


def test_a_member_with_kvm_may(host):
    host.process |= {980, 990}
    assert access.problems() == []
    access.require()


def test_not_a_member_is_told_the_exact_fix(host):
    host.process |= {990}
    (msg,) = access.problems()
    assert "not in the `ownenv` group" in msg and "sudo gpasswd -a $USER ownenv" in msg
    assert "log in again" in msg


def test_added_but_not_logged_in_again(host):
    host.process |= {990}
    host.groups["ownenv"][1] = ["alice"]
    (msg,) = access.problems()
    # Not an admin's job any more: a new login is the fix.
    assert "were added to the `ownenv` group after this login" in msg and "gpasswd" not in msg


def test_a_manager_from_before_the_group(host):
    host.process |= {980, 990}
    host.manager = {1000, 990}
    (msg,) = access.problems()
    assert "systemd user manager (user@1000)" in msg and "systemctl restart user@1000" in msg
    # Inside the manager (session-prepare), its own groups are the process's.
    assert access.problems(manager=False) == []


def test_kvm_too(host):
    host.process |= {980}
    (msg,) = access.problems()
    assert "not in the `kvm` group" in msg and "sudo gpasswd -a $USER kvm" in msg
    host.groups["kvm"][1] = ["alice"]
    (msg,) = access.problems()
    assert "were added to the `kvm` group after this login" in msg and "gpasswd" not in msg
    host.process |= {990}
    assert access.problems() == []


def test_kvm_by_acl_or_world_needs_no_group(host):
    host.process |= {980}
    host.acl = True
    assert access.problems() == []
    host.acl = False
    host.kvm.st_mode = 0o20666
    assert access.problems() == []


def test_a_manager_from_before_kvm(host):
    host.process |= {980, 990}
    host.manager = {1000, 980}
    (msg,) = access.problems()
    assert "`kvm` group" in msg and "systemctl restart user@1000" in msg
    assert access.problems(manager=False) == []


def test_no_kvm_device(host):
    host.process |= {980, 990}
    host.kvm = None
    (msg,) = access.problems()
    assert "there is no /dev/kvm" in msg and "virtualisation" in msg


def test_kvm_not_group_writable_says_so(host):
    host.process |= {980}
    host.kvm.st_mode = 0o20600
    (msg,) = access.problems()
    assert "not read-write for its `kvm` group" in msg


def test_no_group_means_not_installed(host):
    del host.groups["ownenv"]
    host.process |= {990}
    assert "apt install ownenv" in access.problems()[0]


def test_root_is_refused(host, monkeypatch):
    monkeypatch.setattr(access.os, "geteuid", lambda: 0)
    assert "not as root" in access.problems()[0]


def test_every_reason_at_once(host):
    with pytest.raises(config.ConfigError) as exc:
        access.require()
    assert str(exc.value).count("\n  ") == 2


@pytest.mark.parametrize("mod, val, ok", [
    ("kvm_intel", "Y\n", True),
    ("kvm_amd", "1\n", True),
    ("kvm_intel", "N\n", False),
    ("kvm_amd", "0\n", False),
])
def test_nested_kvm_preflight(host, monkeypatch, tmp_path, mod, val, ok):
    host.process |= {980, 990}
    param = tmp_path / mod / "parameters" / "nested"
    param.parent.mkdir(parents=True)
    param.write_text(val)
    monkeypatch.setattr(access, "KVM_NESTED_PARAMS", (param,))
    probs = access.problems(nested=True)
    if ok:
        assert probs == []
    else:
        assert len(probs) == 1
        assert "nested virtualisation is disabled" in probs[0] and mod in probs[0]


def test_nested_kvm_preflight_missing_params(host, monkeypatch, tmp_path):
    host.process |= {980, 990}
    monkeypatch.setattr(access, "KVM_NESTED_PARAMS", (tmp_path / "absent",))
    (msg,) = access.problems(nested=True)
    assert "cannot verify nested virtualisation" in msg


def test_up_refuses_nested_project_when_host_disables_it(refused, host, roots, monkeypatch, capsys, tmp_path):
    host.process |= {980, 990}
    (a,) = roots("a")
    config.Project(name="nestedproj", roots=[a], nested=True).save()
    param = tmp_path / "kvm_amd" / "parameters" / "nested"
    param.parent.mkdir(parents=True)
    param.write_text("0\n")
    monkeypatch.setattr(access, "KVM_NESTED_PARAMS", (param,))
    monkeypatch.setattr(cache, "problem", lambda: "")
    assert cli.main(["up", "nestedproj"]) == 1
    assert "nested virtualisation is disabled" in capsys.readouterr().err
    assert refused == []


# -- which commands are gated ---------------------------------------------------

@pytest.fixture
def refused(host, roots, monkeypatch):
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    started = []
    monkeypatch.setattr(systemd, "systemctl", lambda *a, **k: started.append(a))
    monkeypatch.setattr(systemd, "session_active", lambda name: False)
    monkeypatch.setattr(cli.image, "build", lambda *a: started.append(a) or 0)
    return started


@pytest.mark.parametrize("argv", [["up", "demo"], ["shell", "demo"], ["build"]])
def test_session_commands_refuse_non_members(refused, argv, capsys):
    assert cli.main(argv) == 1
    err = capsys.readouterr().err
    assert "cannot run ownenv sessions yet" in err and "sudo gpasswd -a $USER ownenv" in err
    assert refused == []


def test_up_checks_the_cache_before_starting(refused, host, monkeypatch, capsys):
    host.process |= {980, 990}
    monkeypatch.setattr(cache, "problem", lambda: "squid is not answering: no answer on 127.0.0.1:3129")
    assert cli.main(["up", "demo"]) == 1
    assert "package cache is unavailable" in capsys.readouterr().err and refused == []


@pytest.mark.parametrize("before, stopped", [(True, False), (False, True)])
def test_up_stops_only_a_session_it_started(host, roots, monkeypatch, capsys, before, stopped):
    """An `up` that found the session running leaves it running on exit."""
    host.process |= {980, 990}
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()
    calls = []
    monkeypatch.setattr(systemd, "systemctl", lambda *a, **k: calls.append(a)
                        or __import__("subprocess").CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(systemd, "session_active", lambda name: before)
    monkeypatch.setattr(cache, "problem", lambda: "")
    monkeypatch.setattr(cli, "_warn_if_pending", lambda p: None)
    monkeypatch.setattr(cli, "_ensure_base_image", lambda p: None)
    monkeypatch.setattr(config.Project, "check", lambda self: None)
    monkeypatch.setattr(cli, "_attach", lambda project, command: 0)
    monkeypatch.setattr(cli.shells, "attached", lambda name: [])
    assert cli.main(["up", "demo", "--", "true"]) == 0
    out = capsys.readouterr().out
    assert (("stop", systemd.session_unit("demo")) in calls) == stopped
    assert ("left running (it was running before this `up`); stop it with: ownenv down demo"
            in out) == before


class _FakeVmm:
    """Just the one verb `status`/`list` ask of the backend."""

    def __init__(self, state: str) -> None:
        self._state = state

    def state(self, name: str) -> str:
        return self._state


@pytest.mark.parametrize("argv", [["list"], ["status", "demo"], ["cache", "status"]])
def test_read_only_commands_still_work(refused, argv, monkeypatch):
    from ownenv import session
    monkeypatch.setattr(cli, "backend", lambda: _FakeVmm("ABSENT"))
    monkeypatch.setattr(session, "pending_changes", lambda p: [])
    monkeypatch.setattr(cache, "installed", lambda: True)
    monkeypatch.setattr(cache, "unit_state", lambda: {})
    monkeypatch.setattr(cache, "problem", lambda: "")
    assert cli.main(argv) == 0
