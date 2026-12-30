set shell := ["bash", "-euo", "pipefail", "-c"]

pytest := "uv run --no-project --with pytest pytest"

# List available recipes.
[private]
default:
    @just --list --unsorted

# --- Testing ---

# Run the fast unit test suite (no VMs, isolated XDG).
test *args:
    {{pytest}} {{args}}

# Run the live KVM test suite across built templates (e.g. `just test-live -k nixos`).
test-live *args:
    {{pytest}} test/live -v {{args}}

# Run adversarial egress addon checks against a real mitmdump.
test-egress *args:
    sh test/egress-addon.sh {{args}}

# Run static checks, unit tests, egress addon checks, and live VM tests.
test-all: check test test-egress test-live

# --- Checks ---

# Run all static checks (shellcheck and AppArmor profile parsing).
check: check-sh check-apparmor

# Lint shipped template, module, and guest shell scripts.
check-sh:
    shellcheck -S warning share/templates/*/*.sh share/modules/*/*.sh share/guest/*.sh

# Parse shipped AppArmor profiles (syntax check, no kernel load).
check-apparmor:
    apparmor_parser -Q -K mitmproxy/debian/apparmor-ownenv-mitmdump share/cache/apparmor-ownenv-cache share/proxy/apparmor-ownenv-proxy cloud-hypervisor/apparmor-ownenv-cloud-hypervisor virtiofsd/apparmor-ownenv-virtiofsd share/vsock/apparmor-ownenv-vsock

# --- Building ---

# Build the static `ownenv-guest` Rust binary.
build-guest:
    cd guest && env -u RUSTFLAGS cargo build --release

# Build the main ownenv Debian packages from HEAD into `dist/`.
build-deb *args:
    ./debian/build-deb {{args}}

# Build the `ownenv-mitmproxy` Debian package from HEAD into `dist/`.
build-mitmproxy *args:
    ./mitmproxy/build-deb {{args}}

# Fetch or refresh vendored hypervisor/firmware sources (`--force` to re-fetch).
vendor *args:
    ./cloudhv/vendor.sh {{args}}
    ./cloud-hypervisor/vendor.sh {{args}}
    ./virtiofsd/vendor.sh {{args}}

# Build a VM base image using the checkout's ownenv (e.g. `just build-image fedora`).
build-image *args:
    PYTHONPATH=src python3 -c 'import sys; from ownenv.cli import main; sys.exit(main(["build", *sys.argv[1:]]))' {{args}}

# --- Housekeeping ---

# Remove local test caches and built `.deb` outputs.
clean:
    rm -rf .pytest_cache dist
