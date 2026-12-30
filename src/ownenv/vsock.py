"""Host-side hybrid-vsock forwarder (`ownenv-vsock`).

Runs all vsock forwards (guest -> host egress and direct services) and `expose`
listeners (host -> guest loopback) for a session in a single asyncio process.
Access control layers DAC on the VM's 0700 runtime directory with AppArmor
and per-session Landlock self-sandboxing.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import logging
import os
import signal
import socket
import struct
import sys
from dataclasses import dataclass

from . import landlock

log = logging.getLogger("ownenv.vsock")

BUF = 65536
EXPOSE_SECRET_LEN = 16
EXPOSE_HEADER = struct.Struct(">H")


@dataclass(frozen=True)
class ForwardRule:
    vsock_port: int
    target_unix: str | None = None
    target_host: str = "127.0.0.1"
    target_port: int | None = None

    @property
    def label(self) -> str:
        return self.target_unix or f"{self.target_host}:{self.target_port}"


@dataclass(frozen=True)
class ExposeRule:
    unix_path: str
    guest_port: int


def parse_forward(spec: str) -> ForwardRule:
    """Parse `VSOCK_PORT:unix:/path` or `VSOCK_PORT:HOST:PORT`."""
    port_s, sep, target = spec.partition(":")
    if not sep or not port_s.isdigit():
        raise ValueError(f"bad --forward {spec!r}; expected VSOCK_PORT:TARGET")
    vsock_port = int(port_s)
    if target.startswith("unix:"):
        path = target[5:]
        if not path:
            raise ValueError(f"bad --forward {spec!r}: empty unix path")
        return ForwardRule(vsock_port=vsock_port, target_unix=path)
    host, tsep, tport = target.rpartition(":")
    if not tsep or not host or not tport.isdigit():
        raise ValueError(f"bad --forward {spec!r}; target must be HOST:PORT or unix:/path")
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            raise ValueError(f"bad --forward {spec!r}; unmatched brackets in host")
        host = host[1:-1]
        if not host:
            raise ValueError(f"bad --forward {spec!r}; empty host")
    port = int(tport)
    if not 1 <= port <= 65535:
        raise ValueError(f"bad --forward {spec!r}; target port must be in 1..65535")
    return ForwardRule(vsock_port=vsock_port, target_host=host, target_port=port)


def parse_expose(spec: str) -> ExposeRule:
    """Parse `UNIX_PATH:GUEST_PORT`."""
    path, sep, port_s = spec.rpartition(":")
    if not sep or not path or not port_s.isdigit():
        raise ValueError(f"bad --expose {spec!r}; expected UNIX_PATH:GUEST_PORT")
    return ExposeRule(unix_path=path, guest_port=int(port_s))


async def _pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while chunk := await reader.read(BUF):
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, TimeoutError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass


async def splice(
    a: tuple[asyncio.StreamReader, asyncio.StreamWriter],
    b: tuple[asyncio.StreamReader, asyncio.StreamWriter],
) -> None:
    a_reader, a_writer = a
    b_reader, b_writer = b
    try:
        await asyncio.gather(
            _pump(a_reader, b_writer),
            _pump(b_reader, a_writer),
            return_exceptions=True,
        )
    finally:
        for writer in (a_writer, b_writer):
            try:
                writer.close()
            except OSError:
                pass
        for writer in (a_writer, b_writer):
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass


def _unlink_quiet(path: str) -> None:
    try:
        os.unlink(path)
    except (FileNotFoundError, PermissionError):
        pass


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _prepare_landlock(forwards: list[ForwardRule]) -> tuple[tuple[str, ...], list[int]]:
    """Pre-warm lazy stdlib/NSS state before binding sockets or restricting.

    Note: Landlock ABI <= 8 does not mediate connect(2) on pathname Unix
    sockets (only bind/open/unlink/TCP/signals/abstract sockets), so no
    filesystem rules are granted for `unix:/path` targets.
    """
    # socket.getaddrinfo() lazily imports encodings.idna on its first call;
    # import it before locking down filesystem reads.
    import encodings.idna  # noqa: F401

    tcp_ports: list[int] = []
    hostname_targets: list[tuple[str, int]] = []
    for rule in forwards:
        if rule.target_unix or rule.target_port is None:
            continue
        tcp_ports.append(rule.target_port)
        if not _is_ip_literal(rule.target_host):
            hostname_targets.append((rule.target_host, rule.target_port))

    read_only_files: tuple[str, ...] = ()
    if hostname_targets:
        # Pre-load asyncio's executor module and glibc NSS modules in the main
        # thread (without spawning worker threads) so future hostname lookups
        # work under Landlock and any later executor threads inherit the domain.
        import concurrent.futures.thread  # noqa: F401

        for host, port in hostname_targets:
            try:
                socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError:
                pass
        read_only_files = ("/etc/hosts", "/etc/nsswitch.conf")

    return read_only_files, tcp_ports


def _apply_landlock(read_only_files: tuple[str, ...], tcp_ports: list[int]) -> int | None:
    abi = landlock.restrict(
        read_only_files=read_only_files,
        tcp_connect_ports=tcp_ports,
    )
    if abi is not None:
        log.info(
            "landlock active (ABI v%d, tcp_connect_ports=%s)",
            abi, sorted(set(tcp_ports)),
        )
    return abi


def _make_forward_handler(rule: ForwardRule):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if rule.target_unix:
                upstream = await asyncio.open_unix_connection(rule.target_unix)
            else:
                upstream = await asyncio.open_connection(rule.target_host, rule.target_port)
        except OSError as exc:
            log.error("target %s unreachable: %s", rule.label, exc)
            writer.close()
            return
        await splice((reader, writer), upstream)

    return handle


def _make_expose_handler(vsock_socket: str, vsock_port: int, guest_port: int, secret: bytes):
    header = secret + EXPOSE_HEADER.pack(guest_port)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            gr, gw = await asyncio.open_unix_connection(vsock_socket)
            gw.write(b"CONNECT %d\n" % vsock_port)
            await gw.drain()
            ok = await gr.readline()
        except OSError as exc:
            log.error("guest vsock %s unreachable: %s", vsock_socket, exc)
            writer.close()
            return
        if not ok.startswith(b"OK"):
            log.error("guest refused CONNECT on vsock %d: %r", vsock_port, ok)
            gw.close()
            writer.close()
            return
        try:
            gw.write(header)
            await gw.drain()
        except OSError:
            gw.close()
            writer.close()
            return
        await splice((reader, writer), (gr, gw))

    return handle


async def serve(
    vsock_socket: str,
    forwards: list[ForwardRule],
    exposes: list[ExposeRule] = (),
    *,
    expose_vsock_port: int = 7000,
    expose_secret: bytes = b"",
    apply_landlock: bool = True,
) -> None:
    """Bind every forward and expose unix socket, engage Landlock, then serve until signalled."""
    read_only_files, tcp_ports = _prepare_landlock(forwards) if apply_landlock else ((), [])
    # Python 3.13+ unlinks listening sockets in Server.close() unless disabled;
    # under Landlock REMOVE_FILE is intentionally denied, and egress.py owns cleanup.
    unix_srv_kw: dict[str, object] = {"start_serving": False}
    if sys.version_info >= (3, 13):
        unix_srv_kw["cleanup_socket"] = False

    bound_paths: list[str] = []
    servers: list[asyncio.AbstractServer] = []
    landlocked = False
    try:
        for rule in forwards:
            path = f"{vsock_socket}_{rule.vsock_port}"
            _unlink_quiet(path)
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            srv = await asyncio.start_unix_server(
                _make_forward_handler(rule), path=path, **unix_srv_kw,
            )
            bound_paths.append(path)
            servers.append(srv)
            log.info("forward %s -> %s", path, rule.label)

        for rule in exposes:
            _unlink_quiet(rule.unix_path)
            os.makedirs(os.path.dirname(rule.unix_path) or ".", exist_ok=True)
            handler = _make_expose_handler(
                vsock_socket, expose_vsock_port, rule.guest_port, expose_secret,
            )
            srv = await asyncio.start_unix_server(
                handler, path=rule.unix_path, **unix_srv_kw,
            )
            bound_paths.append(rule.unix_path)
            servers.append(srv)
            log.info(
                "expose %s -> %s vsock %d -> loopback:%d",
                rule.unix_path, vsock_socket, expose_vsock_port, rule.guest_port,
            )

        # Restrict before calling listen()/accept() so no untrusted connection
        # can ever be queued or handled outside the Landlock domain.
        if apply_landlock:
            landlocked = _apply_landlock(read_only_files, tcp_ports) is not None

        for srv in servers:
            await srv.start_serving()

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        await stop.wait()
    finally:
        for srv in servers:
            srv.close()
        for srv in servers:
            await srv.wait_closed()
        if not landlocked:
            for path in bound_paths:
                _unlink_quiet(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ownenv-vsock", description=__doc__)
    parser.add_argument(
        "--vsock-socket", required=True,
        help="Cloud Hypervisor hybrid-vsock unix socket path",
    )
    parser.add_argument(
        "--forward", action="append", default=[],
        help="VSOCK_PORT:HOST:PORT or VSOCK_PORT:unix:/path (repeatable)",
    )
    parser.add_argument(
        "--expose", action="append", default=[],
        help="UNIX_PATH:GUEST_PORT (repeatable; reads secret from --expose-secret-file or OWNENV_EXPOSE_SECRET)",
    )
    parser.add_argument(
        "--expose-secret-file",
        help="path to a file holding the session's 16-byte hex expose secret",
    )
    parser.add_argument("--expose-vsock-port", type=int, default=7000)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")

    try:
        forwards = [parse_forward(s) for s in args.forward]
        exposes = [parse_expose(s) for s in args.expose]
    except ValueError as exc:
        parser.error(str(exc))

    if not forwards and not exposes:
        parser.error("at least one --forward or --expose is required")

    secret = b""
    if exposes:
        raw_secret = ""
        if args.expose_secret_file is not None:
            try:
                with open(args.expose_secret_file, encoding="utf-8") as fh:
                    raw_secret = fh.read().strip()
            except OSError as exc:
                parser.error(f"could not read --expose-secret-file {args.expose_secret_file!r}: {exc}")
        else:
            raw_secret = os.environ.get("OWNENV_EXPOSE_SECRET", "").strip()
        try:
            secret = bytes.fromhex(raw_secret)
        except ValueError:
            secret = b""
        if len(secret) != EXPOSE_SECRET_LEN:
            parser.error("expose secret must hold the session's 16-byte hex secret")

    try:
        asyncio.run(serve(
            args.vsock_socket,
            forwards,
            exposes,
            expose_vsock_port=args.expose_vsock_port,
            expose_secret=secret,
        ))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
