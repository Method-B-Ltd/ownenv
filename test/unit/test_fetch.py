"""Tests for per-template `fetch.sh` scripts, `ownenv fetch`, and auto-fetch."""

from __future__ import annotations

import hashlib
import http.server
import os
import subprocess
import threading
from pathlib import Path

import pytest

from ownenv import cli, config, image
from ownenv.vmm import VmmError


def _serve_dir(directory: Path):
    """Run a quiet local HTTP server serving DIRECTORY on an ephemeral loopback port."""
    class _Quiet(http.server.ThreadingHTTPServer):
        allow_reuse_address = True

    class _QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(directory), **kwargs)

        def log_message(self, format, *args):  # noqa: A002
            pass

    srv = _Quiet(("127.0.0.1", 0), _QuietHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.mark.parametrize("name", ("ubuntu", "debian", "fedora", "arch", "nixos"))
def test_shipped_templates_have_valid_executable_fetch_scripts(name):
    tmpl = config.Template.load(name)
    assert tmpl.fetch is not None and tmpl.fetch.is_file()
    assert os.access(tmpl.fetch, os.X_OK), f"{tmpl.fetch} should be executable"
    res = subprocess.run(["bash", "-n", str(tmpl.fetch)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_shipped_template_metadata_and_nixos_containerfile():
    deb = config.Template.load("debian")
    assert deb.os_family == "debian"
    assert deb.pkg_manager == "apt"
    assert deb.requires == ["debian-repos"]
    assert deb.about is not None and deb.about.is_file()

    fed = config.Template.load("fedora")
    assert fed.os_family == "fedora"
    assert fed.pkg_manager == "dnf"
    assert fed.requires == ["fedora-repos"]
    assert fed.ca_path == "/etc/pki/ca-trust/source/anchors/ownenv-egress.crt"
    assert fed.about is not None and fed.about.is_file()

    arch = config.Template.load("arch")
    assert arch.os_family == "arch"
    assert arch.pkg_manager == "pacman"
    assert arch.requires == ["arch-repos"]
    assert arch.ca_path == "/etc/ca-certificates/trust-source/anchors/ownenv-egress.crt"
    assert arch.about is not None and arch.about.is_file()

    nix = config.Template.load("nixos")
    assert nix.dir is not None and (nix.dir / "Containerfile").is_file()


@pytest.mark.parametrize("tmpl_name, env_var, img_name, sum_file, algo, star", [
    ("ubuntu", "OWNENV_UBUNTU_IMAGE_URL", "resolute-server-cloudimg-amd64.img", "SHA256SUMS", "sha256", "*"),
    ("debian", "OWNENV_DEBIAN_IMAGE_URL", "debian-13-generic-amd64.qcow2", "SHA512SUMS", "sha512", ""),
    ("arch", "OWNENV_ARCH_IMAGE_URL", "Arch-Linux-x86_64-cloudimg.qcow2", "Arch-Linux-x86_64-cloudimg.qcow2.SHA256", "sha256", ""),
])
def test_http_fetch_scripts_download_and_verify_checksums(
    tmp_path, tmpl_name, env_var, img_name, sum_file, algo, star,
):
    web = tmp_path / "web"
    web.mkdir()
    payload = b"fake-qcow2-payload-" + tmpl_name.encode()
    (web / img_name).write_bytes(payload)
    digest = hashlib.new(algo, payload).hexdigest()
    (web / sum_file).write_text(f"{digest} {star}{img_name}\n")

    srv, base_url = _serve_dir(web)
    try:
        tmpl = config.Template.load(tmpl_name)
        dest = tmp_path / "out" / "base.qcow2"
        env = {**os.environ, env_var: base_url}

        # Happy path: downloads and verifies checksum.
        r = subprocess.run(["bash", str(tmpl.fetch), str(dest)], env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert dest.read_bytes() == payload
        assert list(dest.parent.iterdir()) == [dest]

        # Corrupted checksum: fails and leaves no destination or temp file.
        dest.unlink()
        (web / sum_file).write_text(f"{'0' * len(digest)} {star}{img_name}\n")
        r = subprocess.run(["bash", str(tmpl.fetch), str(dest)], env=env, capture_output=True, text=True)
        assert r.returncode != 0
        assert "mismatch" in r.stderr.lower()
        assert not dest.exists()
        assert list(dest.parent.iterdir()) == []
    finally:
        srv.shutdown()


def test_fedora_fetch_script_downloads_and_verifies_bsd_checksum(tmp_path):
    web = tmp_path / "web"
    web.mkdir()
    img_name = "Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
    sum_file = "Fedora-Cloud-45-1.4-x86_64-CHECKSUM"
    payload = b"fake-fedora-qcow2-payload"
    (web / img_name).write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    (web / sum_file).write_text(
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA256\n\n"
        f"# {img_name}: {len(payload)} bytes\n"
        f"SHA256 ({img_name}) = {digest}\n"
        "-----BEGIN PGP SIGNATURE-----\n"
        "fake\n"
        "-----END PGP SIGNATURE-----\n"
    )

    srv, base_url = _serve_dir(web)
    try:
        tmpl = config.Template.load("fedora")
        dest = tmp_path / "out" / "base.qcow2"
        env = {**os.environ, "OWNENV_FEDORA_IMAGE_URL": base_url}

        r = subprocess.run(["bash", str(tmpl.fetch), str(dest)], env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert dest.read_bytes() == payload
        assert list(dest.parent.iterdir()) == [dest]

        dest.unlink()
        (web / sum_file).write_text(f"SHA256 ({img_name}) = {'0' * 64}\n")
        r = subprocess.run(["bash", str(tmpl.fetch), str(dest)], env=env, capture_output=True, text=True)
        assert r.returncode != 0
        assert "mismatch" in r.stderr.lower()
        assert not dest.exists()
        assert list(dest.parent.iterdir()) == []
    finally:
        srv.shutdown()


def test_nixos_fetch_script_invokes_podman_build_and_stages_atomically(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "podman.args"
    stub = bin_dir / "podman"
    stub.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" > "{calls}"
dest=""
for arg in "$@"; do
    case "$arg" in
        type=local,dest=*) dest="${{arg#type=local,dest=}}" ;;
    esac
done
[ -n "$dest" ] || exit 9
printf 'nixos-qcow2' > "$dest/base.qcow2"
""")
    stub.chmod(0o755)

    tmpl = config.Template.load("nixos")
    dest = tmp_path / "out" / "base.qcow2"
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "CHANNEL": "nixos-25.11"}
    r = subprocess.run(["bash", str(tmpl.fetch), str(dest)], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert dest.read_bytes() == b"nixos-qcow2"
    assert list(dest.parent.iterdir()) == [dest]

    argv = calls.read_text().splitlines()
    assert argv[0] == "build"
    assert "CHANNEL=nixos-25.11" in argv
    assert argv[-1] == str(tmpl.dir)


def test_fetch_source_and_auto_fetch_in_source_disk(tmp_path, capsys):
    # Custom user template with a tiny fake fetch.sh
    tdir = config.TEMPLATES_DIR / "custom"
    tdir.mkdir(parents=True)
    (tdir / "provision.sh").write_text("#!/bin/sh\n")
    (tdir / "fetch.sh").write_text(
        '#!/bin/sh\nprintf "%s" "${FAKE_VER:-v1}" > "$1"\n'
    )

    # Auto-fetch via _source_disk when absent
    tmpl = config.Template.load("custom")
    disk = image._source_disk("custom", tmpl)
    assert disk == image.source_disk_path("custom")
    assert disk.read_text() == "v1"

    # Without --force, skips re-fetch
    os.environ["FAKE_VER"] = "v2"
    try:
        assert cli.main(["fetch", "custom"]) == 0
        assert "already present" in capsys.readouterr().out
        assert disk.read_text() == "v1"

        # With --force, re-fetches
        assert cli.main(["fetch", "custom", "--force"]) == 0
        assert disk.read_text() == "v2"
    finally:
        os.environ.pop("FAKE_VER", None)


def test_fetch_source_errors_when_template_has_no_fetch_script():
    tdir = config.TEMPLATES_DIR / "manual"
    tdir.mkdir(parents=True)
    (tdir / "provision.sh").write_text("#!/bin/sh\n")
    with pytest.raises(VmmError, match="has no fetch.sh"):
        image.fetch_source("manual")


def test_bootstrap_seed_masks_wait_services_and_uses_no_block(monkeypatch, tmp_path):
    fake_guest = tmp_path / "ownenv-guest"
    fake_guest.write_bytes(b"guest-bin")
    monkeypatch.setattr(image, "guest_binary", lambda: fake_guest)

    user_data, _, _ = image._bootstrap_seed_files(config.Template.load("arch"))
    assert "systemd-time-wait-sync.service" in user_data
    assert "systemd-networkd-wait-online.service" in user_data
    assert "NetworkManager-wait-online.service" in user_data
    assert "enable, --now, --no-block, ownenv-ch-agent.service" in user_data
