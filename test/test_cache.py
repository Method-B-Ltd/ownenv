"""ownenv.cache, its wiring into egress(), and `ownenv cache` / `ownenv status`."""

import ast
import subprocess

import types

import pytest

from ownenv import cache, cli, config, egress, systemd

TOKEN = "cd" * 32


@pytest.fixture
def packaged(tmp_path, monkeypatch):
    """The ownenv-cache package installed, and this user a client."""
    marker = tmp_path / "share" / "squid.conf"
    marker.parent.mkdir()
    marker.write_text("# squid.conf\n")
    hosts = tmp_path / "state" / "cacheable-hosts"
    hosts.parent.mkdir()
    hosts.write_text("registry.npmjs.org\n")
    clients = tmp_path / "clients"
    clients.mkdir()
    monkeypatch.setattr(cache, "INSTALLED_MARKER", marker)
    monkeypatch.setattr(cache, "HOSTS_FILE", hosts)
    monkeypatch.setattr(cache, "CLIENTS_DIR", clients)
    cache.token_file().write_text(TOKEN + "\n")
    monkeypatch.setattr(cache, "cache_uid", lambda: 982)
    monkeypatch.setattr(cache, "LISTENER_RULE", tmp_path / "listener-rule")
    cache.LISTENER_RULE.write_text("enforced\n")
    return tmp_path


def test_session_env_needs_package_and_token(packaged, monkeypatch):
    monkeypatch.setattr(cache, "in_group", lambda user=None: False)
    env = cache.session_env()
    assert env == {"OWNENV_CACHE": "127.0.0.1:3129",
                   "OWNENV_CACHE_HOSTS": str(cache.HOSTS_FILE),
                   "OWNENV_CACHE_TOKEN_FILE": str(cache.token_file()),
                   "OWNENV_CACHE_UID": "982"}
    # Without a token there is no session to configure: it refuses, it does not go direct.
    cache.token_file().unlink()
    with pytest.raises(config.ConfigError, match="not a client"):
        cache.session_env()


def test_session_env_names_squids_uid_or_refuses(packaged, monkeypatch):
    # The addon trusts no listener on the port but this uid: without it, no session.
    monkeypatch.setattr(cache, "cache_uid", lambda: None)
    with pytest.raises(config.ConfigError, match="no ownenv-cache user"):
        cache.session_env()


def test_session_env_without_package(packaged):
    cache.INSTALLED_MARKER.unlink()
    with pytest.raises(config.ConfigError, match="ownenv-cache package is not installed"):
        cache.session_env()


def test_session_env_without_generated_hosts_file(packaged):
    cache.HOSTS_FILE.unlink()
    with pytest.raises(config.ConfigError, match="systemctl reload ownenv-cache"):
        cache.session_env()


def test_there_is_no_per_user_switch(packaged, capsys):
    with pytest.raises(SystemExit):
        cli.main(["cache", "off"])
    assert "invalid choice: 'off'" in capsys.readouterr().err


def test_not_a_client(packaged, monkeypatch):
    cache.token_file().unlink()
    monkeypatch.setattr(cache, "in_group", lambda user=None: False)
    assert "gpasswd -a $USER ownenv" in cache.setup_problem()
    monkeypatch.setattr(cache, "in_group", lambda user=None: True)
    assert "systemctl reload ownenv-cache" in cache.setup_problem()


def test_require_asks_squid_with_the_token(packaged, monkeypatch):
    asked = []
    monkeypatch.setattr(cache, "probe",
                        lambda token, timeout=1.0: asked.append((token, timeout)) or "")
    cache.require()
    # Long enough for a busy host or a reloading Squid: `up` must not refuse a healthy one.
    assert asked == [(TOKEN, 5.0)]
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "no answer on 127.0.0.1:3129 (ConnectionRefusedError)")
    monkeypatch.setattr(cache, "unit_state", lambda: {"ActiveState": "inactive", "SubState": "dead"})
    with pytest.raises(config.ConfigError) as exc:
        cache.require()
    msg = str(exc.value)
    assert "package cache is unavailable" in msg and "ConnectionRefusedError" in msg
    assert "ownenv cache status" in msg and "sudo systemctl start ownenv-cache.service" in msg


@pytest.mark.parametrize("state, says, not_says", [
    # Crash-looping (a full disk, a bad conf.d): already being started; the journal has why.
    ({"ActiveState": "activating", "SubState": "auto-restart", "Result": "exit-code",
      "NRestarts": "3"}, ["keeps failing", "exit-code", "restarted 3 times",
                          "journalctl -u ownenv-cache.service"], ["systemctl start"]),
    ({"ActiveState": "activating", "SubState": "start-pre", "Result": "success",
      "NRestarts": "4"}, ["keeps failing (restarted 4 times)"], ["systemctl start", "success"]),
    # One watchdog recovery: waiting to restart, or restarting, the first time. Not an admin's.
    ({"ActiveState": "activating", "SubState": "auto-restart", "Result": "watchdog",
      "NRestarts": "0"}, ["is activating", "try again"], ["keeps failing"]),
    ({"ActiveState": "activating", "SubState": "start-pre", "Result": "success",
      "NRestarts": "1"}, ["is activating"], ["keeps failing"]),
    # The second failure: it does keep failing.
    ({"ActiveState": "activating", "SubState": "auto-restart", "Result": "exit-code",
      "NRestarts": "1"}, ["keeps failing (last result: exit-code, restarted 1 times)"], []),
    ({"ActiveState": "failed", "SubState": "failed", "Result": "watchdog"},
     ["failed (result: watchdog)", "journalctl", "systemctl restart"], []),
    ({"ActiveState": "active", "SubState": "running"}, ["running but not answering", "watchdog"],
     ["systemctl start"]),
    ({"ActiveState": "inactive", "SubState": "dead"}, ["sudo systemctl start ownenv-cache.service"],
     []),
])
def test_a_failing_cache_is_explained_by_its_unit_state(state, says, not_says):
    msg = cache.failing(state)
    assert all(s in msg for s in says), msg
    assert not any(s in msg for s in not_says), msg


class _Started(Exception):
    pass


def _capture_mitmdump(monkeypatch):
    seen = {}

    def start_mitm(name, argv, env, **_):
        seen["name"], seen["argv"], seen["env"] = name, argv, env
        # The per-launch copies exist while mitmdump would run.
        seen["copies"] = [a for a in argv if a.endswith(".py")]
        seen["exist"] = all(__import__("os").path.exists(a) for a in seen["copies"])
        raise _Started
    monkeypatch.setattr(egress, "_start_mitm", start_mitm)
    monkeypatch.setattr(egress, "_tool", lambda name: name)
    ca_dir = config.DATA_DIR / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "mitmproxy-ca.pem").write_text("dummy")
    (ca_dir / "mitmproxy-dhparam.pem").write_text("dummy")
    return seen


def _run_egress():
    with pytest.raises(_Started):
        with egress.egress(name="demo", vsock_port=1, vsock_socket="/tmp/fake-vsock",
                           services=[], settings=config.Settings()):
            pass


def test_egress_loads_cache_route_after_the_allowlist(packaged, monkeypatch):
    seen = _capture_mitmdump(monkeypatch)
    _run_egress()
    scripts = [seen["argv"][i + 1] for i, a in enumerate(seen["argv"]) if a == "-s"]
    assert [s.split(".")[1] for s in scripts] == ["addon", "cache_route"]
    assert seen["exist"]
    assert seen["env"]["OWNENV_CACHE"] == "127.0.0.1:3129"
    assert seen["env"]["OWNENV_CACHE_TOKEN_FILE"] == str(cache.token_file())
    # The token itself is never in the environment or on the command line.
    assert TOKEN not in " ".join(seen["argv"]) and TOKEN not in " ".join(seen["env"].values())
    # Copies removed on the way out.
    assert not any(__import__("os").path.exists(s) for s in scripts)


@pytest.mark.parametrize("why", ["no package", "no token"])
def test_egress_without_the_cache_does_not_start(packaged, monkeypatch, why):
    if why == "no package":
        cache.INSTALLED_MARKER.unlink()
    else:
        cache.token_file().unlink()
    seen = _capture_mitmdump(monkeypatch)
    with pytest.raises(config.ConfigError, match="package cache"):
        with egress.egress(name="demo", vsock_port=1, vsock_socket="/tmp/fake-vsock",
                           services=[], settings=config.Settings()):
            pass
    # Refused before anything was started or copied.
    assert seen == {} and not list(config.LOG_DIR.glob("demo.*.py"))


def test_classify():
    assert cache.classify("hit") == "hit"
    assert cache.classify("fwd=miss;stored") == "miss"
    assert cache.classify("fwd=stale;detail=match") == "revalidated"
    assert cache.classify("-") == "other"
    # What squid-openssl 7.7 actually sends.
    assert cache.classify("hit;detail=match") == "hit"
    assert cache.classify("detail=mismatch") == "miss"


def _write_log(name, text):
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    egress.decision_log(name).write_text(text)


def test_usage_from_session_logs():
    _write_log("a", "t CACHE registry.npmjs.org hit age=1 size=4490 200 https://x\n"
                    "t CACHE registry.npmjs.org fwd=miss;stored age=- size=10 200 https://y\n"
                    "t CACHE-SKIP registry.npmjs.org carries cookie; not cacheable, direct\n")
    _write_log("b", "t CACHE x fwd=stale;detail=match age=- size=- 200 http://z\n"
                    "t CACHE-ERROR x Connection reset by peer; request failed\n")
    (config.LOG_DIR / "a.listener.log").write_text("t CACHE x hit age=1 size=1 200 u\n")
    u = cache.usage(cache.session_logs())
    assert (u.hits, u.misses, u.revalidated, u.skipped, u.errors) == (1, 1, 1, 1, 1)
    assert u.hit_bytes == 4490
    assert "3 routed: 1 hits, 1 revalidated, 1 misses (67% served from cache" in u.summary()


def test_session_state():
    log = egress.decision_log("s")
    assert cache.session_state(log) == "no session log"
    _write_log("s", "2026-11-16T10:00:00 LOAD x mitmproxy 12.3.1; 1 allowed patterns\n")
    assert cache.session_state(log).startswith("not loaded")
    _write_log("s", "2026-11-16T10:00:00 LOAD x mitmproxy 12.3.1; 1 allowed; cache 127.0.0.1:3129\n")
    assert cache.session_state(log) == "routing via the cache"
    log.write_text(log.read_text() + "2026-11-16T10:05:00 CACHE-ERROR x Connection killed: "
                   "ownenv package cache unavailable; request failed\n")
    assert cache.session_state(log) == (
        "routing via the cache; 1 failed, the last at 10:05:00 "
        "(Connection killed: ownenv package cache unavailable; request failed)")
    log.write_text(log.read_text() + "2026-11-16T10:06:00 CACHE x hit age=1 size=1 200 https://x\n")
    assert cache.session_state(log).endswith("; fetched fine since 10:06:00")


def test_cache_status_output(packaged, monkeypatch, capsys):
    monkeypatch.setattr(cache, "unit_state", lambda: {
        "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
        "UnitFileState": "enabled", "MainPID": "4242"})
    monkeypatch.setattr(cache, "confinement", lambda pid: "ownenv-cache//&unconfined (enforce)")
    monkeypatch.setattr(cache, "members_watched", lambda: True)
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "" if token == TOKEN else "bad")
    monkeypatch.setattr(cache, "store_size", lambda: None)
    monkeypatch.setattr(cache, "access_log_summary", lambda: None)
    _write_log("a", "t CACHE r hit age=1 size=1000000 200 https://x\n")
    assert cli.main(["cache"]) == 0
    out = capsys.readouterr().out
    assert "service   ownenv-cache.service: active (running), enabled" in out
    assert "apparmor  enforced (ownenv-cache//&unconfined (enforce))" in out
    assert "you       a client" in out
    assert "health    ok" in out
    assert "1 routed: 1 hits" in out and "1.0 MB from hits" in out


def test_cache_status_not_installed(packaged, capsys):
    cache.INSTALLED_MARKER.unlink()
    assert cli.main(["cache", "status"]) == 1
    assert "NOT INSTALLED -- ownenv requires" in capsys.readouterr().out


def test_cache_status_says_what_a_failing_cache_means(packaged, monkeypatch, capsys):
    monkeypatch.setattr(cache, "unit_state", lambda: {"ActiveState": "failed", "UnitFileState": "enabled"})
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "no answer on 127.0.0.1:3129 (ConnectionRefusedError)")
    monkeypatch.setattr(cache, "store_size", lambda: None)
    monkeypatch.setattr(cache, "access_log_summary", lambda: None)
    cli.main(["cache"])
    out = capsys.readouterr().out
    assert "health    FAILING: no answer" in out and "sessions will not start" in out
    assert "failed (result: ?)" in out and "journalctl -u ownenv-cache.service" in out


def test_cache_clear_needs_root(monkeypatch, capsys):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    ran = []
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **k: ran.append(a))
    assert cli.main(["cache", "clear"]) == 1
    assert "sudo /usr/libexec/ownenv/ownenv-cache-helper clear" in capsys.readouterr().err
    assert ran == []


def test_status_shows_pkgcache(packaged, roots, monkeypatch, capsys):
    from ownenv import session
    (a,) = roots("a")
    config.Project(name="demo", roots=[a]).save()

    class _Running:
        def state(self, name): return "RUNNING"

    monkeypatch.setattr(cli, "backend", lambda: _Running())
    monkeypatch.setattr(session, "pending_changes", lambda p: [])
    monkeypatch.setattr(systemd, "session_active", lambda name: True)
    monkeypatch.setattr(cli.shells, "attached", lambda name: [])
    _write_log("demo", "2026-11-16T10:00:00 LOAD x mitmproxy 12.3.1; cache 127.0.0.1:3129\n"
                       "2026-11-16T10:00:01 CACHE x hit age=1 size=1 200 https://x\n")
    cli.main(["status", "demo"])
    assert "pkgcache  routing via the cache\n" in capsys.readouterr().out
    monkeypatch.setattr(systemd, "session_active", lambda name: False)
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "")
    cli.main(["status", "demo"])
    assert "pkgcache  a session started now fetches through it\n" in capsys.readouterr().out


def test_helper_agrees_with_ownenv():
    """The root helper imports nothing from ownenv; its copies must match."""
    tree = ast.parse((config.SHARE / "cache" / "ownenv-cache-helper").read_text())
    consts = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign)
              for t in node.targets if hasattr(t, "id")}
    assert ast.literal_eval(consts["GROUP"]) == cache.GROUP
    assert ast.literal_eval(consts["UNIT"]) == cache.UNIT
    text = (config.SHARE / "cache" / "ownenv-cache-helper").read_text()
    assert '"/var/lib/ownenv-cache"' in text and cache.CLIENTS_DIR == __import__(
        "pathlib").Path("/var/lib/ownenv-cache/clients")
    assert '"/usr/share/ownenv/cache"' in text and cache.CACHE_SHARE.as_posix() == "/usr/share/ownenv/cache"
    squid = (config.SHARE / "cache" / "squid.conf").read_text()
    assert f"http_port {cache.ADDR[0]}:{cache.ADDR[1]}" in squid
    assert "/var/lib/ownenv-cache/squid-tokens" in squid
    assert "/var/lib/ownenv-cache/cacheable-hosts" in squid
    assert cache.HOSTS_FILE == __import__("pathlib").Path("/var/lib/ownenv-cache/cacheable-hosts")
    unit = (config.SHARE / "cache" / "ownenv-cache.service").read_text()
    assert f"SocketBindAllow=tcp:{cache.ADDR[1]}" in unit
    nft = (config.SHARE / "cache" / "ownenv-cache.nft").read_text()
    assert f"tcp dport {cache.ADDR[1]}" in nft and "@CLIENTS@" in nft


def test_helper_renders_nft(tmp_path):
    env = {"OWNENV_CACHE_SHARE": str(config.SHARE / "cache"), "PATH": "/usr/bin:/bin"}
    code = ("import importlib.machinery, importlib.util, sys;"
            "l = importlib.machinery.SourceFileLoader('h', sys.argv[1]);"
            "s = importlib.util.spec_from_loader('h', l); m = importlib.util.module_from_spec(s);"
            "l.exec_module(m); print(m.render_nft([1000, 1001])); print('---');"
            "print(m.render_nft([]))")
    out = subprocess.run(["python3", "-c", code, str(config.SHARE / "cache" / "ownenv-cache-helper")],
                         env=env, capture_output=True, text=True, check=True).stdout
    full, empty = out.split("---")
    assert "elements = { 1000, 1001 }" in full and "@CLIENTS@" not in full
    assert "elements" not in empty.split("set cache_clients")[1].split("}")[0]


# The `socket` rule itself, not the template's comments about it.
RULE = 'socket cgroupv2 level 2 "'


def test_helper_renders_the_listener_rule(monkeypatch):
    """Rule 3 (only Squid may answer on its port), in each of its three forms."""
    monkeypatch.setenv("OWNENV_CACHE_SHARE", str(config.SHARE / "cache"))
    m = _load_helper(monkeypatch, euid=1000)
    allow = 'socket cgroupv2 level 2 "system.slice/ownenv-cache.service" return'
    jump = ("iif lo ip daddr 127.0.0.1 tcp dport 3129 tcp flags & (syn | ack) == syn "
            "jump cache_listener")
    enforced = m.render_nft([1000], m.ENFORCED)
    # Squid's own listener let by, then everything else reset -- in that order,
    # so a `socket` match that breaks (no level-2 cgroup) falls to the reset.
    chain = enforced.split("chain cache_listener {")[1]
    assert allow in chain and chain.index(allow) < chain.index("reject with tcp reset")
    assert jump in enforced and "@LISTENER_CGROUP@" not in enforced
    assert "type filter hook input priority filter" in enforced
    # The unit's cgroup is where systemd puts the unit: the level is its depth.
    assert m.LISTENER_CGROUP.count("/") + 1 == 2 and m.LISTENER_CGROUP.endswith(f"/{cache.UNIT}")
    closed = m.render_nft([1000], m.CLOSED)
    assert RULE not in closed and jump in closed
    assert "reject with tcp reset" in closed.split("chain cache_listener {")[1]
    off = m.render_nft([1000], m.OFF)
    assert "jump cache_listener" not in off.split("chain input {")[1].split("}")[0]
    assert RULE not in off


@pytest.fixture
def nft_host(monkeypatch, tmp_path):
    """load_nft against a stand-in cgroup tree and nft: which form loads, and what is said."""
    monkeypatch.setenv("OWNENV_CACHE_SHARE", str(config.SHARE / "cache"))
    m = _load_helper(monkeypatch, euid=1000)
    root = tmp_path / "cgroup"
    root.mkdir()
    (root / "cgroup.controllers").write_text("cpu memory\n")
    monkeypatch.setattr(m, "CGROUP_ROOT", root)
    monkeypatch.setattr(m, "LISTENER_STATE", tmp_path / "state" / "listener-rule")
    monkeypatch.setattr(m, "_write_atomic", lambda path, text, uid, gid, mode: path.write_text(text))
    host = types.SimpleNamespace(m=m, root=root, loaded=[], refuse=lambda text: "",
                                 unit=root / m.LISTENER_CGROUP)

    def nft(text):
        err = host.refuse(text)
        if not err:
            host.loaded.append(text)
        return err
    monkeypatch.setattr(m, "_nft", nft)
    host.state = lambda: m.LISTENER_STATE.read_text()
    return host


def test_load_nft_enforces_the_listener_rule_while_the_unit_runs(nft_host, capsys):
    nft_host.unit.mkdir(parents=True)
    nft_host.m.load_nft([1000])
    assert RULE in nft_host.loaded[-1] and nft_host.state() == "enforced\n"
    assert capsys.readouterr().err == ""


def test_load_nft_resets_everything_while_the_unit_is_stopped(nft_host):
    nft_host.m.load_nft([1000])                 # no cgroup: the guard, reloading a stopped unit
    assert RULE not in nft_host.loaded[-1]
    assert "jump cache_listener" in nft_host.loaded[-1] and nft_host.state() == "closed\n"


def test_load_nft_says_loudly_when_the_rule_cannot_load(nft_host, capsys):
    nft_host.unit.mkdir(parents=True)
    nft_host.refuse = lambda text: "Error: syntax error, unexpected cgroupv2" \
        if RULE in text else ""
    nft_host.m.load_nft([1000])
    assert "jump cache_listener" not in nft_host.loaded[-1].split("chain input {")[1].split("}")[0]
    err = capsys.readouterr().err
    assert "unexpected cgroupv2" in err and "NOT ENFORCED" in err and "5.13" in err
    assert nft_host.state().startswith("off nft could not load it")
    # cgroup v1: not even tried.
    (nft_host.root / "cgroup.controllers").unlink()
    nft_host.m.load_nft([1000])
    assert nft_host.state().startswith("off no cgroup v2") and "NOT ENFORCED" in capsys.readouterr().err


def test_load_nft_a_unit_stopping_meanwhile_is_closed_not_off(nft_host):
    nft_host.unit.mkdir(parents=True)

    def gone(text):                             # nft's lookup of the path finds it removed
        if RULE in text:
            nft_host.unit.rmdir()
            return "Error: cgroupv2 path fails: No such file or directory"
        return ""
    nft_host.refuse = gone
    nft_host.m.load_nft([1000])
    assert nft_host.state() == "closed\n"


def test_load_nft_fails_on_anything_else(nft_host):
    nft_host.refuse = lambda text: "Error: Could not process rule"
    with pytest.raises(subprocess.CalledProcessError):
        nft_host.m.load_nft([1000])


def _status(monkeypatch, capsys, unit):
    monkeypatch.setattr(cache, "unit_state", lambda: unit)
    monkeypatch.setattr(cache, "members_watched", lambda: True)
    monkeypatch.setattr(cache, "confinement", lambda pid: "-")
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "")
    monkeypatch.setattr(cache, "store_size", lambda: None)
    monkeypatch.setattr(cache, "access_log_summary", lambda: None)
    cli.main(["cache"])
    return capsys.readouterr().out


def test_cache_status_reports_the_listener_rule(packaged, monkeypatch, capsys):
    unit = {"ActiveState": "active"}
    out = _status(monkeypatch, capsys, unit)
    assert "listener  only ownenv-cache.service's own Squid may answer" in out
    cache.LISTENER_RULE.write_text("off no cgroup v2 hierarchy at /sys/fs/cgroup\n")
    out = _status(monkeypatch, capsys, unit)
    assert "listener  NOT ENFORCED: no cgroup v2 hierarchy" in out and "5.13" in out
    # No rule loaded: a stopped unit is exactly when that matters, so still said.
    unit["ActiveState"] = "inactive"
    assert "listener  NOT ENFORCED" in _status(monkeypatch, capsys, unit)
    cache.LISTENER_RULE.unlink()
    assert "listener  unknown" in _status(monkeypatch, capsys, unit)


@pytest.mark.parametrize("active", ["inactive", "failed", "deactivating", "activating"])
@pytest.mark.parametrize("state", ["enforced\n", "closed\n"])
def test_cache_status_says_a_stopped_unit_is_down(packaged, monkeypatch, capsys, active, state):
    """The state file is the last start's: stopping rewrites nothing, so it can
    say `enforced` for a cgroup that is gone. The table then resets every
    connection, and that is what status says."""
    cache.LISTENER_RULE.write_text(state)
    out = _status(monkeypatch, capsys, {"ActiveState": active})
    assert (f"listener  ownenv-cache.service is down ({active}): nothing answers on "
            f"127.0.0.1:3129, and the nft rule resets every connection") in out
    assert "may answer" not in out


def _load_helper(monkeypatch=None, euid=None):
    import importlib.machinery, importlib.util, os as _os
    if euid is not None:
        monkeypatch.setattr(_os, "geteuid", lambda: euid)
    path = str(config.SHARE / "cache" / "ownenv-cache-helper")
    loader = importlib.machinery.SourceFileLoader("ownenv_cache_helper", path)
    spec = importlib.util.spec_from_loader("ownenv_cache_helper", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_helper_ignores_path_overrides_as_root(monkeypatch, tmp_path):
    monkeypatch.setenv("OWNENV_CACHE_SHARE", str(tmp_path / "evil-share"))
    monkeypatch.setenv("OWNENV_CACHE_STATE", str(tmp_path / "evil-state"))
    monkeypatch.setenv("OWNENV_MODULES_SHARE", str(tmp_path / "evil-mods"))
    monkeypatch.setenv("OWNENV_MODULES_ETC", str(tmp_path / "evil-etc-mods"))
    as_root = _load_helper(monkeypatch, euid=0)
    assert str(as_root.SHARE) == "/usr/share/ownenv/cache"
    assert str(as_root.STATE) == "/var/lib/ownenv-cache"
    assert str(as_root.MODULES_SHARE) == "/usr/share/ownenv/modules"
    assert str(as_root.MODULES_ETC) == "/etc/ownenv/modules"
    as_user = _load_helper(monkeypatch, euid=1000)
    assert as_user.SHARE == tmp_path / "evil-share" and as_user.STATE == tmp_path / "evil-state"
    assert as_user.MODULES_SHARE == tmp_path / "evil-mods"
    assert as_user.MODULES_ETC == tmp_path / "evil-etc-mods"


def test_helper_generates_cacheable_hosts_from_system_modules(monkeypatch, tmp_path):
    m = _load_helper(monkeypatch, euid=1000)
    share_mods = tmp_path / "share-mods"
    etc_mods = tmp_path / "etc-mods"
    out = tmp_path / "cacheable-hosts"
    m.MODULES_SHARE, m.MODULES_ETC, m.CACHEABLE_HOSTS = share_mods, etc_mods, out
    monkeypatch.setattr(m, "_write_atomic", lambda path, text, uid, gid, mode: path.write_text(text))

    # Empty module dirs still produce a valid Squid dstdomain file.
    assert m.write_cacheable_hosts() == []
    assert ".invalid\n" in out.read_text()

    (share_mods / "python").mkdir(parents=True)
    (share_mods / "python" / "module.toml").write_text(
        'cacheable_hosts = ["PyPI.org", "files.pythonhosted.org"]\n'
    )
    (share_mods / "node").mkdir(parents=True)
    (share_mods / "node" / "module.toml").write_text(
        'cacheable_hosts = ["registry.npmjs.org", "bad host", "*.wildcard.example"]\n'
    )
    # /etc overrides /usr/share for the same module name, and adds new modules.
    (etc_mods / "node").mkdir(parents=True)
    (etc_mods / "node" / "module.toml").write_text(
        'cacheable_hosts = ["npm.internal.example"]\n'
    )
    (etc_mods / "extra").mkdir(parents=True)
    (etc_mods / "extra" / "module.toml").write_text(
        'cacheable_hosts = [".mirror.example.org"]\n'
    )

    hosts = m.write_cacheable_hosts()
    assert hosts == [".mirror.example.org", "files.pythonhosted.org", "npm.internal.example", "pypi.org"]
    lines = [l for l in out.read_text().splitlines() if l and not l.startswith("#")]
    assert lines == hosts


def test_helper_writes_an_include_per_conf_d_file(monkeypatch, tmp_path):
    m = _load_helper(monkeypatch, euid=1000)
    conf_d = tmp_path / "conf.d"
    m.CONF_D, m.LOCAL_INCLUDES = conf_d, tmp_path / "includes.conf"
    monkeypatch.setattr(m, "_write_atomic", lambda path, text, uid, gid, mode: path.write_text(text))
    m.write_local_includes()                       # no conf.d at all: still a valid file
    assert "include" not in m.LOCAL_INCLUDES.read_text().replace("# Generated", "")
    conf_d.mkdir()
    (conf_d / "20-dns.conf").write_text("x")
    (conf_d / "10-peer.conf").write_text("x")
    (conf_d / "notes.txt").write_text("x")
    m.write_local_includes()
    lines = [l for l in m.LOCAL_INCLUDES.read_text().splitlines() if l.startswith("include")]
    assert lines == [f"include {conf_d}/10-peer.conf", f"include {conf_d}/20-dns.conf"]


def test_cache_status_warns_when_membership_is_not_watched(packaged, monkeypatch, capsys):
    monkeypatch.setattr(cache, "unit_state", lambda: {"ActiveState": "active", "MainPID": "1"})
    monkeypatch.setattr(cache, "confinement", lambda pid: "unconfined")
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "")
    monkeypatch.setattr(cache, "members_watched", lambda: False)
    monkeypatch.setattr(cache, "store_size", lambda: None)
    monkeypatch.setattr(cache, "access_log_summary", lambda: None)
    cli.main(["cache"])
    assert "members   ownenv-cache-members.path is not running" in capsys.readouterr().out


def _members_changed(monkeypatch, group_states, synced, running=True):
    """Run members_changed with the group reading each of GROUP_STATES in turn."""
    m = _load_helper(monkeypatch, euid=1000)
    states = iter(group_states)
    current = {"uids": next(states)}
    reloads = []

    def run(argv, **_):
        reloads.append(argv)
        synced[:] = current["uids"]            # the reload's sync reads the group as it is now
        current["uids"] = next(states, current["uids"])  # ... and then it changes again
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(m, "client_uids", lambda: current["uids"])
    monkeypatch.setattr(m, "synced_uids", lambda: list(synced))
    monkeypatch.setattr(m, "_running", lambda: running)
    monkeypatch.setattr(m.subprocess, "run", run)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    m.members_changed()
    return reloads


def test_members_changed_ignores_unrelated_changes(monkeypatch):
    assert _members_changed(monkeypatch, [[1000, 1001]], [1000, 1001]) == []


def test_members_changed_reloads_once_per_change(monkeypatch):
    reloads = _members_changed(monkeypatch, [[1000, 1001]], [1000])
    assert reloads == [["systemctl", "try-reload-or-restart", "ownenv-cache.service"]]


def test_members_changed_catches_a_change_during_the_reload(monkeypatch):
    # bob added; while that reload's sync runs, carol is added too: a second reload.
    synced = [1000]
    reloads = _members_changed(monkeypatch, [[1000, 1001], [1000, 1001, 1002]], synced)
    assert len(reloads) == 2 and synced == [1000, 1001, 1002]


def test_members_changed_leaves_a_stopped_cache_alone(monkeypatch):
    assert _members_changed(monkeypatch, [[1000, 1001]], [1000], running=False) == []


def test_members_changed_is_bounded(monkeypatch):
    m_states = [[1000 + i] for i in range(20)]   # a group that never settles
    reloads = _members_changed(monkeypatch, m_states, [])
    assert len(reloads) == 5


def test_members_units():
    path = (config.SHARE / "cache" / "ownenv-cache-members.path").read_text()
    svc = (config.SHARE / "cache" / "ownenv-cache-members.service").read_text()
    unit = (config.SHARE / "cache" / "ownenv-cache.service").read_text()
    assert "PathChanged=/etc/group" in path and "Unit=ownenv-cache-members.service" in path
    # Neither may end up failed after a burst: a failed path unit stops watching.
    assert "TriggerLimitIntervalSec=0" in path and "StartLimitIntervalSec=0" in svc
    assert "ExecStart=/usr/libexec/ownenv/ownenv-cache-helper members-changed" in svc
    assert f"Wants={cache.MEMBERS_PATH}" in unit and "PartOf=ownenv-cache.service" in path
    install = (config.SHARE.parent / "debian" / "ownenv-cache.install").read_text()
    assert "ownenv-cache-members.path" in install and "ownenv-cache-members.service" in install


def test_config_is_parsed_before_start_and_reload():
    """A bad conf.d file must fail a start in the journal, and fail a reload
    before the HUP, so the running Squid keeps serving."""
    unit = (config.SHARE / "cache" / "ownenv-cache.service").read_text().splitlines()
    parse = "/usr/sbin/squid-openssl -f /usr/share/ownenv/cache/squid.conf -k parse"
    pre = [l.split("=", 1)[1] for l in unit if l.startswith("ExecStartPre=")]
    reload = [l.split("=", 1)[1] for l in unit if l.startswith("ExecReload=")]
    # After sync (which writes the conf.d includes it reads), before Squid runs.
    assert pre == ["+/usr/libexec/ownenv/ownenv-cache-helper sync", parse,
                   "/usr/sbin/squid-openssl -f /usr/share/ownenv/cache/squid.conf -N -z"]
    assert reload == ["+/usr/libexec/ownenv/ownenv-cache-helper sync", parse, "/bin/kill -HUP $MAINPID"]
    # The same -f as Squid itself runs with.
    exec_start = next(l for l in unit if l.startswith("ExecStart="))
    assert "-f /usr/share/ownenv/cache/squid.conf -N -d1" in exec_start


def test_storage_cap_is_checked_against_its_disk(monkeypatch, tmp_path):
    import os as _os
    real_statvfs = _os.statvfs
    m = _load_helper(monkeypatch, euid=1000)
    store = tmp_path / "store"
    store.mkdir()
    (store / "obj").write_bytes(b"x" * 4096)
    conf = tmp_path / "storage.conf"
    shipped = (config.SHARE / "cache" / "etc" / "storage.conf").read_text()
    assert m.cache_dirs(shipped) == [(__import__("pathlib").Path("/var/cache/ownenv-cache"), 2048)]
    conf.write_text(f"# cache_dir ufs /elsewhere 9999 16 256\ncache_dir ufs {store} 2048 16 256\n")

    def fs(size_mb, free_mb):
        st = _os.statvfs_result((4096, 4096, size_mb * 256, free_mb * 256, free_mb * 256,
                                 0, 0, 0, 0, 255))
        monkeypatch.setattr(m.os, "statvfs", lambda path: st)
    fs(29000, 4400)                    # this VM's root: 2 GB fits
    assert m.storage_problem(conf) == ""
    fs(29000, 2000)                    # 2 GB free is not room for a 2 GB cap and the reserve
    why = m.storage_problem(conf)
    assert "capped at 2048 MB" in why and "Lower the cap (at most about" in why
    assert "systemctl restart ownenv-cache.service" in why
    fs(300, 290)                       # a small disk: refused whatever is free
    assert m.storage_problem(conf)
    # Squid's MB are MiB: 2048 MB is 2147 MB (10^6) of disk. A 2900 MiB disk
    # with 2250 MiB free fits it reckoned in 10^6 bytes, not in MiB.
    fs(2900, 2250)
    assert "Squid needs 2295 MB" in m.storage_problem(conf)
    # Large disks cap the free-space reserve at 2 GiB instead of requiring 5% of a TB-scale volume.
    fs(1_800_000, 45_000)
    assert m.storage_problem(conf) == ""
    fs(1_800_000, 3_000)
    why = m.storage_problem(conf)
    assert "2048 MB of the disk kept free" in why and "Squid needs 4198 MB" in why
    # Caps add up per filesystem: two stores that each fit alone, together not.
    other = tmp_path / "store2"
    other.mkdir()
    fs(29000, 4400)
    conf.write_text(f"cache_dir ufs {store} 2048 16 256\ncache_dir ufs {other} 2048 16 256\n")
    why = m.storage_problem(conf)
    assert "share one filesystem, capped at 4096 MB together" in why and "in all" in why
    conf.write_text(f"cache_dir ufs {store} 2048 16 256\n")
    # Not created yet: `squid -z` makes it, and the next start checks.
    conf.write_text(f"cache_dir ufs {tmp_path / 'absent'} 2048 16 256\n")
    monkeypatch.setattr(m.os, "statvfs", real_statvfs)
    assert m.storage_problem(conf) == ""


# -- AppArmor: on by default, never in the way ----------------------------------

@pytest.fixture
def aa_host(tmp_path, monkeypatch):
    """A host whose AppArmor facts each test sets: kernel switch, tools, disable link."""
    enabled = tmp_path / "enabled"
    enabled.write_text("Y\n")
    monkeypatch.setattr(cache, "APPARMOR_ENABLED", enabled)
    monkeypatch.setattr(cache, "APPARMOR_DISABLE", tmp_path / "disable" / "ownenv-cache")
    monkeypatch.setattr(cache, "CONTAINER_MARK", tmp_path / "container")
    monkeypatch.setattr(cache.shutil, "which", lambda name, path=None: f"/usr/sbin/{name}")
    return types.SimpleNamespace(enabled=enabled, disable=tmp_path / "disable" / "ownenv-cache")


def test_apparmor_state_enforced(aa_host):
    assert cache.apparmor_state("ownenv-cache//&unconfined (enforce)") == \
        "enforced (ownenv-cache//&unconfined (enforce))"
    assert cache.apparmor_state("ownenv-cache (enforce)").startswith("enforced")
    assert cache.apparmor_state("ownenv-cache (complain)").startswith("COMPLAIN")


def test_apparmor_state_says_why_it_is_not_loaded(aa_host, monkeypatch):
    # A load that failed: Squid runs unconfined, and the fix is named.
    msg = cache.apparmor_state("unconfined")
    assert msg.startswith("NOT LOADED: the profile did not load") and "apparmor on" in msg
    assert "Squid runs as unconfined" in msg
    aa_host.disable.parent.mkdir()
    aa_host.disable.symlink_to("/etc/apparmor.d/ownenv-cache")      # dangling is still set
    assert "disabled by an admin" in cache.apparmor_state("unconfined")
    (aa_host.disable.parent.parent / "container").write_text("lxc\n")
    assert "is a container" in cache.apparmor_state("unconfined")
    (aa_host.disable.parent.parent / "container").unlink()
    monkeypatch.setattr(cache.shutil, "which", lambda name, path=None: None)
    assert "tools are not installed" in cache.apparmor_state("unconfined")
    aa_host.enabled.write_text("N\n")
    assert "not enabled on this host" in cache.apparmor_state("unconfined")
    aa_host.enabled.unlink()                                          # no AppArmor module at all
    assert "not enabled on this host" in cache.apparmor_state("unconfined")
    # Nothing to say for a stopped Squid.
    assert cache.apparmor_state("-") == "-"


def test_cache_status_shows_an_unloaded_profile_without_failing(packaged, aa_host, monkeypatch,
                                                               capsys):
    monkeypatch.setattr(cache, "unit_state", lambda: {
        "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
        "MainPID": "4242"})
    monkeypatch.setattr(cache, "confinement", lambda pid: "unconfined")
    monkeypatch.setattr(cache, "members_watched", lambda: True)
    monkeypatch.setattr(cache, "probe", lambda token, timeout=1.0: "")
    monkeypatch.setattr(cache, "store_size", lambda: None)
    monkeypatch.setattr(cache, "access_log_summary", lambda: None)
    aa_host.enabled.write_text("N\n")
    assert cli.main(["cache"]) == 0
    assert "apparmor  NOT LOADED: AppArmor is not enabled on this host" in capsys.readouterr().out


def test_helper_apparmor_off_keeps_whatever_disables_it(monkeypatch, tmp_path):
    m = _load_helper(monkeypatch, euid=1000)
    ran = []
    monkeypatch.setattr(m.subprocess, "run", lambda argv, **kw: ran.append(argv)
                        or subprocess.CompletedProcess(argv, 0))
    monkeypatch.setattr(m, "APPARMOR_LINK", tmp_path / "apparmor.d" / "ownenv-cache")
    monkeypatch.setattr(m, "APPARMOR_DISABLE", tmp_path / "apparmor.d" / "disable" / "ownenv-cache")
    m.apparmor("off")                                   # nothing there: the standard link
    assert m.APPARMOR_DISABLE.readlink() == m.APPARMOR_LINK
    assert ["apparmor_parser", "-R", str(m.APPARMOR_LINK)] in ran
    m.apparmor("off")                                   # again: the link is kept
    m.APPARMOR_DISABLE.unlink()
    m.APPARMOR_DISABLE.write_text("")                   # an admin's own (empty) file
    m.apparmor("off")                                   # used to raise FileExistsError
    assert not m.APPARMOR_DISABLE.is_symlink() and m.APPARMOR_DISABLE.read_text() == ""


def test_the_unit_names_the_profile_so_that_it_never_stops_the_cache():
    unit = (config.SHARE / "cache" / "ownenv-cache.service").read_text().splitlines()
    assert "AppArmorProfile=-ownenv-cache" in unit
    assert not any(l.startswith("AppArmorProfile=ownenv") for l in unit)


# -- the watchdog (ownenv-cache-watchdog.c) -----------------------------------

def test_watchdog_wiring_agrees():
    share = config.SHARE / "cache"
    unit = (share / "ownenv-cache.service").read_text()
    exec_start = next(l for l in unit.splitlines() if l.startswith("ExecStart="))
    argv = exec_start.split("=", 1)[1].split()
    # The probe first, then Squid as before; same port and token file as the helper's.
    assert argv[:3] == ["/usr/libexec/ownenv/ownenv-cache-watchdog", str(cache.ADDR[1]),
                        "/var/lib/ownenv-cache/watchdog-token"]
    assert argv[3] == "/usr/sbin/squid-openssl"
    for line in ("Type=notify", "WatchdogSec=20s", "NotifyAccess=all", "RestartMaxDelaySec=5min"):
        assert line in unit.splitlines()
    helper = (share / "ownenv-cache-helper").read_text()
    assert 'WATCHDOG_TOKEN = STATE / "watchdog-token"' in helper
    c = (share / "ownenv-cache-watchdog.c").read_text()
    assert f'#define HEALTH_PATH "{cache.HEALTH_PATH}"' in c and cache.TOKEN_HEADER in c
    # Squid's uid may reach its own port (the probe runs as it), before the
    # rule that rejects every local destination.
    nft = (share / "ownenv-cache.nft").read_text()
    out = nft.split("chain squid_out")[1]
    assert out.index(f"ip daddr 127.0.0.1 tcp dport {cache.ADDR[1]} accept") < out.index("fib daddr type")
    aa = (share / "apparmor-ownenv-cache").read_text()
    assert "/usr/libexec/ownenv/ownenv-cache-watchdog mr," in aa and "watchdog-token r," in aa
    install = (config.SHARE.parent / "debian" / "ownenv-cache.install").read_text()
    assert "debian/generated/ownenv-cache-watchdog usr/libexec/ownenv/" in install


@pytest.fixture
def watchdog_bin(tmp_path):
    import shutil
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        pytest.skip("no C compiler")
    out = tmp_path / "ownenv-cache-watchdog"
    subprocess.run([cc, "-Wall", "-Wextra", "-Werror", "-O2", "-o", str(out),
                    str(config.SHARE / "cache" / "ownenv-cache-watchdog.c")], check=True)
    return out


def test_watchdog_pings_only_while_squid_answers(watchdog_bin, tmp_path):
    """The real binary against a stand-in Squid and a stand-in systemd."""
    import os
    import socket
    import threading
    import time
    import http.server

    state = {"code": 200, "seen": []}

    class Squid(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_HEAD(self):
            state["seen"].append((self.path, self.headers.get(cache.TOKEN_HEADER)))
            self.send_response(state["code"] if self.headers.get(cache.TOKEN_HEADER) == TOKEN else 403)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Squid)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(str(tmp_path / "notify"))
    notify.settimeout(0.1)
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n")

    def pings(seconds):
        got, end = [], time.time() + seconds
        while time.time() < end:
            try:
                got.append(notify.recv(64))
            except OSError:
                pass
        return got

    env = {"WATCHDOG_USEC": "2000000", "NOTIFY_SOCKET": str(tmp_path / "notify"), "PATH": "/bin"}
    # "Squid" here is a sleep: the binary execs it, keeping its pid.
    squid = subprocess.Popen([str(watchdog_bin), str(server.server_address[1]), str(token),
                              "/bin/sleep", "30"], env=env)
    try:
        assert set(pings(2.7)) == {b"WATCHDOG=1"}   # one probe a second (2 s / 4, at least 1 s)
        assert state["seen"][0] == (f"http://ownenv-cache:{server.server_address[1]}{cache.HEALTH_PATH}",
                                    TOKEN)
        state["code"] = 503                          # answering, but not well: no pings
        pings(1.2)
        assert pings(2.2) == []
        state["code"] = 200
        token.write_text("not a token\n")            # no valid token: no probe that could pass
        pings(1.2)
        assert pings(2.2) == []
        token.write_text(TOKEN + "\n")
        assert pings(2.2)
        # The exec'd program kept the pid, and the probe is its child.
        assert open(f"/proc/{squid.pid}/cmdline").read().startswith("/bin/sleep")
        def ppid(pid):
            # Any other process may exit between listdir and open (a busy host).
            try:
                return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1]
            except (OSError, IndexError):
                return None
        kids = [p for p in os.listdir("/proc") if p.isdigit() and ppid(p) == str(squid.pid)]
        assert len(kids) == 1
    finally:
        squid.kill()
        squid.wait()
        server.shutdown()
    # Squid gone, so is the probe (PR_SET_PDEATHSIG).
    time.sleep(0.3)
    assert not os.path.exists(f"/proc/{kids[0]}/stat") or \
        open(f"/proc/{kids[0]}/stat").read().split()[2] == "Z"


def test_watchdog_without_systemd_watchdog_just_execs(watchdog_bin):
    out = subprocess.run([str(watchdog_bin), "3129", "/nonexistent", "/bin/echo", "squid"],
                         env={"PATH": "/bin"}, capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout == "squid\n"


def test_watchdog_probes_on_a_fixed_schedule(watchdog_bin, tmp_path):
    """A slow answer must not push the next probe back: probes start every
    WatchdogSec/4 however long each took, or slow probes stretch the period and
    fewer of them fit before systemd's deadline than the unit counts on."""
    import socket
    import threading
    import time
    import http.server

    starts = []

    class SlowSquid(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_HEAD(self):
            starts.append(time.monotonic())
            time.sleep(0.5)                  # within the 0.6 s timeout of a 1 s interval
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowSquid)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(str(tmp_path / "notify"))
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n")
    env = {"WATCHDOG_USEC": "2000000", "NOTIFY_SOCKET": str(tmp_path / "notify"), "PATH": "/bin"}
    squid = subprocess.Popen([str(watchdog_bin), str(server.server_address[1]), str(token),
                              "/bin/sleep", "30"], env=env)
    try:
        time.sleep(5.3)
    finally:
        squid.kill()
        squid.wait()
        server.shutdown()
    # 1 s apart (a fixed sleep after each would make it 1.5 s: 3 in this time).
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    assert len(starts) >= 4 and all(0.8 < g < 1.2 for g in gaps), gaps


# -- nested: no cache of its own (ownenv.nesting) --------------------------------

@pytest.fixture
def nested(tmp_path, monkeypatch):
    """This machine is an ownenv guest whose outer session publishes its proxy."""
    from ownenv import nesting
    ca = tmp_path / "outer-ca.crt"
    ca.write_text("-----BEGIN CERTIFICATE-----\n")
    env = tmp_path / "session.env"
    env.write_text(f"OWNENV_LISTEN_HOST=0.0.0.0\nOWNENV_EGRESS_PROXY=127.0.0.1:8080\n"
                   f"OWNENV_EGRESS_CA={ca}\n")
    monkeypatch.setattr(nesting, "SESSION_ENV", env)
    return ca


def test_nested_egress_goes_through_the_outer_proxy_with_no_cache(nested, monkeypatch):
    # No package installed, no token: a nested session must not need either.
    called = []
    monkeypatch.setattr(cache, "session_env", lambda: called.append(1) or {})
    seen = _capture_mitmdump(monkeypatch)
    _run_egress()
    scripts = [seen["argv"][i + 1] for i, a in enumerate(seen["argv"]) if a == "-s"]
    assert [s.split(".")[1] for s in scripts] == ["addon"]  # no cache_route
    assert seen["env"]["OWNENV_UPSTREAM"] == "127.0.0.1:8080"
    assert "OWNENV_CACHE" not in seen["env"] and not called
    argv = " ".join(seen["argv"])
    assert "connection_strategy=lazy" in argv
    assert f"ssl_verify_upstream_trusted_ca={nested}" in argv


def test_nested_needs_no_cache(nested):
    assert cache.problem() == ""
    cache.require()


def test_not_nested_still_needs_the_cache(packaged, monkeypatch):
    seen = _capture_mitmdump(monkeypatch)
    _run_egress()
    argv = " ".join(seen["argv"])
    assert "OWNENV_UPSTREAM" not in seen["env"] and "connection_strategy" not in argv
