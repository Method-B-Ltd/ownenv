//! Static guest runtime (`ownenv-guest`):
//!   forward  guest TCP -> host vsock (and optional host -> guest `expose` listener)
//!   agent    guest control agent (exec, exec_stream, pty, push, pull) over vsock

use std::collections::HashMap;
use std::fmt::Display;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::exit;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

mod agent;

const AF_VSOCK: libc::c_int = 40;
const CID_HOST: u32 = libc::VMADDR_CID_HOST;
const BUF: usize = 65536;
const PUMP_STACK: usize = 64 * 1024;
const EXPOSE_SECRET_LEN: usize = 16;

fn note(msg: impl Display) {
    eprintln!("ownenv-guest: {msg}");
}

// ---------------------------------------------------------------------------
// vsock
// ---------------------------------------------------------------------------

#[repr(C)]
struct SockaddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: libc::c_ushort,
    svm_port: u32,
    svm_cid: u32,
    svm_zero: [u8; 4],
}

impl SockaddrVm {
    const LEN: libc::socklen_t = std::mem::size_of::<Self>() as libc::socklen_t;

    fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_family: AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_zero: [0; 4],
        }
    }
}

fn vsock_connect(cid: u32, port: u32) -> io::Result<OwnedFd> {
    unsafe {
        let raw = libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0);
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let addr = SockaddrVm::new(cid, port);
        if libc::connect(raw, &addr as *const _ as *const libc::sockaddr, SockaddrVm::LEN) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

fn vsock_listen(port: u32) -> io::Result<OwnedFd> {
    unsafe {
        let raw = libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0);
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let addr = SockaddrVm::new(libc::VMADDR_CID_ANY, port);
        if libc::bind(raw, &addr as *const _ as *const libc::sockaddr, SockaddrVm::LEN) < 0
            || libc::listen(raw, 128) < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

fn vsock_accept(listener: &OwnedFd) -> io::Result<(OwnedFd, u32)> {
    let mut addr = SockaddrVm::new(0, 0);
    let mut len = SockaddrVm::LEN;
    unsafe {
        let raw = libc::accept(
            listener.as_raw_fd(),
            &mut addr as *mut _ as *mut libc::sockaddr,
            &mut len,
        );
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((OwnedFd::from_raw_fd(raw), addr.svm_cid))
    }
}

// ---------------------------------------------------------------------------
// Splicing
// ---------------------------------------------------------------------------

/// Stream socket shared by reference across both splice directions without dup(2).
struct Sock(OwnedFd);

impl Sock {
    fn shutdown_write(&self) {
        unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_WR) };
    }
}

impl Read for &Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

impl Write for &Sock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(self.0.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn pump(from: &Sock, to: &Sock) {
    let (mut reader, mut writer) = (from, to);
    let mut buf = vec![0u8; BUF];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    to.shutdown_write();
}

fn splice(a: Sock, b: Sock) {
    thread::scope(|scope| {
        let spawned = thread::Builder::new()
            .stack_size(PUMP_STACK)
            .spawn_scoped(scope, || pump(&a, &b));
        match spawned {
            Ok(_) => pump(&b, &a),
            Err(e) => note(format_args!("cannot spawn a pump thread: {e}")),
        }
    });
}

// ---------------------------------------------------------------------------
// forward
// ---------------------------------------------------------------------------

struct Forward {
    listen: SocketAddr,
    vsock_port: u32,
}

fn accept_loop(listener: TcpListener, forward: Forward, host_cid: u32) {
    loop {
        let client = match listener.accept() {
            Ok((stream, _)) => Sock(OwnedFd::from(stream)),
            Err(e) => {
                note(format_args!("accept on {}: {e}", forward.listen));
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let upstream = match vsock_connect(host_cid, forward.vsock_port) {
            Ok(fd) => Sock(fd),
            Err(e) => {
                note(format_args!(
                    "no route to host over vsock port {}: {e}",
                    forward.vsock_port
                ));
                continue;
            }
        };
        let spawned = thread::Builder::new()
            .stack_size(PUMP_STACK)
            .spawn(move || splice(client, upstream));
        if let Err(e) = spawned {
            note(format_args!("cannot spawn a connection thread: {e}"));
        }
    }
}

struct ExposeConfig {
    secret: [u8; EXPOSE_SECRET_LEN],
    ports: Vec<u16>,
}

fn expose_loop(listener: OwnedFd, host_cid: u32, config: Arc<ExposeConfig>) {
    loop {
        let (conn, cid) = match vsock_accept(&listener) {
            Ok(accepted) => accepted,
            Err(e) => {
                note(format_args!("expose accept: {e}"));
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if cid != host_cid {
            note(format_args!("expose: refused a connection from CID {cid}"));
            continue;
        }
        let config = Arc::clone(&config);
        let spawned = thread::Builder::new()
            .stack_size(PUMP_STACK)
            .spawn(move || expose_one(Sock(conn), &config));
        if let Err(e) = spawned {
            note(format_args!("cannot spawn a connection thread: {e}"));
        }
    }
}

fn set_read_timeout(sock: &Sock, secs: libc::time_t) {
    let tv = libc::timeval { tv_sec: secs, tv_usec: 0 };
    unsafe {
        libc::setsockopt(
            sock.0.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn expose_one(conn: Sock, config: &ExposeConfig) {
    let mut header = [0u8; EXPOSE_SECRET_LEN + 2];
    set_read_timeout(&conn, 5);
    if let Err(e) = (&conn).read_exact(&mut header) {
        note(format_args!("expose: no header: {e}"));
        return;
    }
    set_read_timeout(&conn, 0);

    // Constant-time secret check.
    let mismatch = header[..EXPOSE_SECRET_LEN]
        .iter()
        .zip(config.secret.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if mismatch != 0 {
        note("expose: refused a connection without this session's secret");
        return;
    }
    let port = u16::from_be_bytes([header[EXPOSE_SECRET_LEN], header[EXPOSE_SECRET_LEN + 1]]);
    if !config.ports.contains(&port) {
        note(format_args!("expose: refused guest port {port}, which is not exposed"));
        return;
    }
    // Literal IPv4/IPv6 loopbacks: avoids getaddrinfo in a statically linked glibc binary.
    let targets = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
    ];
    match TcpStream::connect(&targets[..]) {
        Ok(stream) => splice(conn, Sock(OwnedFd::from(stream))),
        Err(e) => note(format_args!("expose: guest port {port}: {e}")),
    }
}

fn parse_secret(hex: &str) -> Option<[u8; EXPOSE_SECRET_LEN]> {
    if hex.len() != EXPOSE_SECRET_LEN * 2 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; EXPOSE_SECRET_LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn cmd_forward(argv: &[String]) -> Result<(), Fail> {
    const FLAGS: &[&str] = &[
        "listen-host",
        "listen-port",
        "vsock-port",
        "host-cid",
        "forward",
        "expose-vsock-port",
        "expose-secret",
        "expose-port",
    ];
    let flags = Flags::parse(argv, FLAGS)?;

    // Parse as literal IP (no NSS/getaddrinfo in static binary); 0.0.0.0 lets containers on
    // docker0 reach the proxy through the bridge gateway.
    let raw_host = flags.one("listen-host").unwrap_or("0.0.0.0");
    let host: IpAddr = raw_host
        .parse()
        .map_err(|_| Fail::usage(format!("--listen-host {raw_host:?} is not a literal IP address")))?;

    let host_cid: u32 = flags.int("host-cid", CID_HOST)?;
    let listen_port: u16 = flags.int("listen-port", 8080)?;
    let vsock_port: u32 = flags
        .one("vsock-port")
        .ok_or_else(|| Fail::usage("--vsock-port is required"))?
        .parse()
        .map_err(|_| Fail::usage("--vsock-port must be a number"))?;

    let mut forwards = vec![Forward {
        listen: SocketAddr::new(host, listen_port),
        vsock_port,
    }];
    for spec in flags.many("forward") {
        let (lhs, rhs) = spec
            .split_once(':')
            .ok_or_else(|| Fail::usage(format!("--forward {spec:?} is not LISTEN_PORT:VSOCK_PORT")))?;
        let listen_port: u16 = lhs
            .parse()
            .map_err(|_| Fail::usage(format!("--forward {spec:?}: bad listen port")))?;
        let vsock_port: u32 = rhs
            .parse()
            .map_err(|_| Fail::usage(format!("--forward {spec:?}: bad vsock port")))?;
        forwards.push(Forward {
            listen: SocketAddr::new(host, listen_port),
            vsock_port,
        });
    }

    let mut bound = Vec::new();
    for forward in forwards {
        let listener = TcpListener::bind(forward.listen)
            .map_err(|e| Fail::runtime(format!("cannot bind {}: {e}", forward.listen)))?;
        note(format_args!(
            "forwarding {} -> vsock {host_cid}:{}",
            forward.listen, forward.vsock_port
        ));
        bound.push((listener, forward));
    }

    let expose = match flags.one("expose-vsock-port") {
        None => None,
        Some(raw) => {
            let port: u32 = raw
                .parse()
                .map_err(|_| Fail::usage("--expose-vsock-port must be a number"))?;
            let raw_secret = flags
                .one("expose-secret")
                .ok_or_else(|| Fail::usage("--expose-vsock-port needs --expose-secret"))?;
            let secret = parse_secret(raw_secret)
                .ok_or_else(|| Fail::usage("--expose-secret must be 32 hex digits"))?;
            let mut ports = Vec::new();
            for raw in flags.many("expose-port") {
                ports.push(raw.parse::<u16>().map_err(|_| {
                    Fail::usage(format!("--expose-port {raw:?} is not a port"))
                })?);
            }
            let listener = vsock_listen(port)
                .map_err(|e| Fail::runtime(format!("cannot listen on vsock port {port}: {e}")))?;
            note(format_args!(
                "exposing loopback ports {ports:?} to CID {host_cid} on vsock {port}"
            ));
            Some((listener, Arc::new(ExposeConfig { secret, ports })))
        }
    };

    let mut threads = Vec::new();
    if let Some((listener, config)) = expose {
        threads.push(thread::spawn(move || expose_loop(listener, host_cid, config)));
    }
    for (listener, forward) in bound {
        threads.push(thread::spawn(move || accept_loop(listener, forward, host_cid)));
    }
    for handle in threads {
        let _ = handle.join();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

struct Fail {
    code: i32,
    msg: String,
}

impl Fail {
    fn usage(msg: impl Into<String>) -> Self {
        Fail { code: 2, msg: msg.into() }
    }

    fn runtime(msg: impl Into<String>) -> Self {
        Fail { code: 1, msg: msg.into() }
    }
}

struct Flags {
    named: HashMap<String, Vec<String>>,
}

impl Flags {
    fn parse(argv: &[String], allowed: &[&str]) -> Result<Flags, Fail> {
        let mut named: HashMap<String, Vec<String>> = HashMap::new();
        let mut args = argv.iter();
        while let Some(arg) = args.next() {
            match arg.strip_prefix("--") {
                Some(name) => {
                    if !allowed.contains(&name) {
                        return Err(Fail::usage(format!("unknown option --{name}")));
                    }
                    let value = args
                        .next()
                        .ok_or_else(|| Fail::usage(format!("--{name} needs a value")))?;
                    named.entry(name.to_string()).or_default().push(value.clone());
                }
                None => return Err(Fail::usage(format!("unexpected argument {arg:?}"))),
            }
        }
        Ok(Flags { named })
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.named.get(name)?.last().map(String::as_str)
    }

    fn many(&self, name: &str) -> &[String] {
        self.named.get(name).map_or(&[], Vec::as_slice)
    }

    fn int<T: FromStr>(&self, name: &str, default: T) -> Result<T, Fail> {
        match self.one(name) {
            None => Ok(default),
            Some(raw) => raw
                .parse()
                .map_err(|_| Fail::usage(format!("--{name} {raw:?} is not a number"))),
        }
    }
}

const USAGE: &str = "\
ownenv-guest -- guest runtime inside an ownenv VM

  ownenv-guest forward --vsock-port N [--listen-host IP] [--listen-port N]
                       [--host-cid N] [--forward LISTEN_PORT:VSOCK_PORT]...
                       [--expose-vsock-port N --expose-secret HEX
                        [--expose-port PORT]...]

  ownenv-guest agent [--port N]
";

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let result = match argv.get(1).map(String::as_str) {
        Some("forward") => cmd_forward(&argv[2..]),
        Some("agent") => agent::cmd_agent(&argv[2..]),
        Some("-h") | Some("--help") => {
            print!("{USAGE}");
            return;
        }
        Some(other) => Err(Fail::usage(format!("unknown subcommand {other:?}"))),
        None => Err(Fail::usage("a subcommand is required")),
    };
    if let Err(fail) = result {
        note(&fail.msg);
        if fail.code == 2 {
            eprint!("{USAGE}");
        }
        exit(fail.code);
    }
}
