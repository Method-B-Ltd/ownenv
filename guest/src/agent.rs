//! Guest control agent listening on AF_VSOCK (paired with `ownenv.vmm.chagent`).
//!
//! Protocol (one op per connection):
//!   request: JSON header line (`\n`-terminated) [+ raw payload for `push`]
//!   reply:   JSON header line (`\n`-terminated) [+ raw payload for `exec`/`pull`]
//!   pty:     `{"pty":true,"framed":true}\n` followed by 5-byte-framed (`>BI`)
//!            DATA (0), RESIZE (1, `>HH`), and EXIT (2, `>i`) messages; or raw
//!            pipe if `"framed":true` was not requested.
//!
//! Access control is DAC on the host's 0700 hybrid-vsock socket directory.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::thread;

use crate::{note, vsock_accept, vsock_listen, Fail, Sock};

const AGENT_PORT: u32 = 9000;
const MAX_HEADER: usize = 1 << 20;
const BUF: usize = 65536;

const PTY_DATA: u8 = 0;
const PTY_RESIZE: u8 = 1;
const PTY_EXIT: u8 = 2;
const MAX_PTY_FRAME: usize = 1 << 20;

// Minimal hand-rolled JSON subset to keep the static binary dependency-free.

enum Json {
    Str(String),
    Int(i64),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
    Bool(bool),
    Null,
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(n) => Some(*n),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_str_vec(&self) -> Option<Vec<String>> {
        match self {
            Json::Arr(items) => items.iter().map(|v| v.as_str().map(String::from)).collect(),
            _ => None,
        }
    }
    fn as_str_map(&self) -> Vec<(String, String)> {
        match self {
            Json::Obj(kv) => kv
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect(),
            _ => Vec::new(),
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Parser { b, i: 0 }
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn value(&mut self) -> Result<Json, ()> {
        self.ws();
        match self.peek().ok_or(())? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Json::Str(self.string()?)),
            b't' | b'f' => self.boolean(),
            b'n' => {
                self.expect(b"null")?;
                Ok(Json::Null)
            }
            _ => self.number(),
        }
    }
    fn expect(&mut self, word: &[u8]) -> Result<(), ()> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(())
        }
    }
    fn boolean(&mut self) -> Result<Json, ()> {
        if self.expect(b"true").is_ok() {
            Ok(Json::Bool(true))
        } else {
            self.expect(b"false")?;
            Ok(Json::Bool(false))
        }
    }
    fn number(&mut self) -> Result<Json, ()> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i])
            .ok()
            .and_then(|s| s.parse().ok())
            .map(Json::Int)
            .ok_or(())
    }
    fn array(&mut self) -> Result<Json, ()> {
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            out.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(out));
                }
                _ => return Err(()),
            }
        }
    }
    fn object(&mut self) -> Result<Json, ()> {
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.i += 1;
            let val = self.value()?;
            out.push((key, val));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(out));
                }
                _ => return Err(()),
            }
        }
    }
    fn string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.i += 1;
        let mut s = String::new();
        loop {
            let c = self.peek().ok_or(())?;
            self.i += 1;
            match c {
                b'"' => return Ok(s),
                b'\\' => {
                    let e = self.peek().ok_or(())?;
                    self.i += 1;
                    match e {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'/' => s.push('/'),
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'r' => s.push('\r'),
                        b'b' => s.push('\u{0008}'),
                        b'f' => s.push('\u{000C}'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&cp) {
                                if self.peek() != Some(b'\\') {
                                    return Err(());
                                }
                                self.i += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(());
                                }
                                self.i += 1;
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(());
                                }
                                let scalar = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                s.push(char::from_u32(scalar).ok_or(())?);
                            } else {
                                s.push(char::from_u32(cp).ok_or(())?);
                            }
                        }
                        _ => return Err(()),
                    }
                }
                _ => {
                    let start = self.i - 1;
                    while self.peek().is_some_and(|b| b & 0xC0 == 0x80) {
                        self.i += 1;
                    }
                    s.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?);
                }
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        let hex = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| ())?;
        let v = u32::from_str_radix(hex, 16).map_err(|_| ())?;
        self.i += 4;
        Ok(v)
    }
}

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Connection handling
// ---------------------------------------------------------------------------

/// Read one `\n`-terminated header line one byte at a time so payload bytes stay in the socket.
fn read_header_line(sock: &Sock) -> Result<Vec<u8>, ()> {
    let mut line = Vec::new();
    let mut one = [0u8; 1];
    loop {
        match (&*sock).read(&mut one) {
            Ok(0) => return Err(()),
            Ok(_) => {
                if one[0] == b'\n' {
                    return Ok(line);
                }
                line.push(one[0]);
                if line.len() > MAX_HEADER {
                    return Err(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
}

fn send_header(sock: &Sock, header: &str) {
    let mut line = header.to_string();
    line.push('\n');
    let _ = (&*sock).write_all(line.as_bytes());
}

fn send_error(sock: &Sock, msg: &str) {
    let mut s = String::from("{\"error\":");
    json_escape(msg, &mut s);
    s.push('}');
    send_header(sock, &s);
}

fn apply_env(cmd: &mut Command, req: &Json) {
    if let Some(env) = req.get("env") {
        for (k, v) in env.as_str_map() {
            cmd.env(k, v);
        }
    }
}

fn op_exec(sock: &Sock, req: &Json) {
    let Some(argv) = req.get("argv").and_then(Json::as_str_vec) else {
        send_error(sock, "exec: missing or malformed argv");
        return;
    };
    if argv.is_empty() {
        send_error(sock, "exec: empty argv");
        return;
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).stdin(Stdio::null());
    if let Some(cwd) = req.get("cwd").and_then(Json::as_str) {
        cmd.current_dir(cwd);
    }
    apply_env(&mut cmd, req);

    match cmd.output() {
        Ok(out) => {
            let mut body = out.stdout;
            body.extend_from_slice(&out.stderr);
            let code = out.status.code().unwrap_or(-1);
            send_header(sock, &format!("{{\"exit\":{code},\"len\":{}}}", body.len()));
            let _ = (&*sock).write_all(&body);
        }
        Err(e) => {
            let mut s = String::from("{\"exit\":127,\"len\":0,\"error\":");
            json_escape(&e.to_string(), &mut s);
            s.push('}');
            send_header(sock, &s);
        }
    }
}

fn op_exec_stream(sock: &Sock, req: &Json) {
    let Some(argv) = req.get("argv").and_then(Json::as_str_vec) else {
        send_error(sock, "exec_stream: missing or malformed argv");
        return;
    };
    if argv.is_empty() {
        send_error(sock, "exec_stream: empty argv");
        return;
    }
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        send_error(sock, "exec_stream: pipe failed");
        return;
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    let write_fd2 = unsafe { libc::dup(write_fd) };
    if write_fd2 < 0 {
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        send_error(sock, "exec_stream: dup failed");
        return;
    }
    let stdout_io = unsafe { Stdio::from_raw_fd(write_fd) };
    let stderr_io = unsafe { Stdio::from_raw_fd(write_fd2) };
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(stdout_io)
        .stderr(stderr_io);
    if let Some(cwd) = req.get("cwd").and_then(Json::as_str) {
        cmd.current_dir(cwd);
    }
    apply_env(&mut cmd, req);

    let spawned = cmd.spawn();
    // Drop Command so parent's pipe write-ends close before reading to EOF.
    drop(cmd);
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            unsafe { libc::close(read_fd); }
            let mut s = String::from("{\"exit\":127,\"error\":");
            json_escape(&e.to_string(), &mut s);
            s.push('}');
            send_header(sock, &s);
            return;
        }
    };
    let mut reader = unsafe { File::from_raw_fd(read_fd) };
    let mut buf = [0u8; BUF];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                send_header(sock, &format!("{{\"out\":{n}}}"));
                if (&*sock).write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
    send_header(sock, &format!("{{\"exit\":{code}}}"));
}

fn op_pull(sock: &Sock, req: &Json) {
    let Some(path) = req.get("path").and_then(Json::as_str) else {
        send_error(sock, "pull: missing path");
        return;
    };
    match std::fs::read(path) {
        Ok(data) => {
            send_header(sock, &format!("{{\"size\":{}}}", data.len()));
            let _ = (&*sock).write_all(&data);
        }
        Err(e) => send_error(sock, &e.to_string()),
    }
}

fn op_push(sock: &Sock, req: &Json) {
    let Some(path) = req.get("path").and_then(Json::as_str).map(String::from) else {
        send_error(sock, "push: missing path");
        return;
    };
    let Some(size) = req.get("size").and_then(Json::as_i64).filter(|n| *n >= 0) else {
        send_error(sock, "push: missing or negative size");
        return;
    };
    let mut data = vec![0u8; size as usize];
    if (&*sock).read_exact(&mut data).is_err() {
        send_error(sock, "push: short payload");
        return;
    }
    let mode = req.get("mode").and_then(Json::as_i64).unwrap_or(0o644) as u32;
    if let Err(e) = write_file(&path, &data, mode) {
        send_error(sock, &e.to_string());
        return;
    }
    let mut s = String::from("{\"wrote\":");
    s.push_str(&data.len().to_string());
    s.push_str(",\"path\":");
    json_escape(&path, &mut s);
    s.push('}');
    send_header(sock, &s);
}

/// Write via sibling temp file + atomic rename so replacing the running binary avoids ETXTBSY.
/// Skips rewriting when an existing regular file already has identical bytes so inodes of
/// running binaries (e.g. `ownenv-guest`) are not unlinked as `(deleted)`.
fn write_file(path: &str, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let p = std::path::Path::new(path);
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.is_file() && meta.len() == data.len() as u64 {
            if let Ok(existing) = std::fs::read(p) {
                if existing == data {
                    if (meta.permissions().mode() & 0o7777) != (mode & 0o7777) {
                        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
                    }
                    return Ok(());
                }
            }
        }
    }
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let name = p.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "destination has no filename")
    })?;
    let tmp = p.with_file_name(format!(".{}.tmp.{}", name.to_string_lossy(), std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, p)
    };
    let result = write();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn handle(sock: Sock) {
    let Ok(line) = read_header_line(&sock) else {
        return;
    };
    let Ok(req) = Parser::new(&line).value() else {
        send_error(&sock, "malformed request header");
        return;
    };
    match req.get("op").and_then(Json::as_str) {
        Some("exec") => op_exec(&sock, &req),
        Some("exec_stream") => op_exec_stream(&sock, &req),
        Some("pull") => op_pull(&sock, &req),
        Some("push") => op_push(&sock, &req),
        Some("pty") => op_pty(&sock, &req),
        other => send_error(&sock, &format!("unknown op {other:?}")),
    }
}

// ---------------------------------------------------------------------------
// PTY relay
// ---------------------------------------------------------------------------

fn open_pty_master() -> std::io::Result<OwnedFd> {
    unsafe {
        let raw = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let master = OwnedFd::from_raw_fd(raw);
        if libc::grantpt(raw) != 0 || libc::unlockpt(raw) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(master)
    }
}

fn pts_name(master: &OwnedFd) -> std::io::Result<CString> {
    let mut buf = [0 as libc::c_char; 256];
    let rc = unsafe { libc::ptsname_r(master.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { CStr::from_ptr(buf.as_ptr()).to_owned() })
}

fn set_winsize(fd: libc::c_int, rows: u16, cols: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ as libc::c_ulong, &ws);
    }
}

fn send_pty_frame(fd: libc::c_int, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    write_all_fd(fd, &hdr)?;
    if !payload.is_empty() {
        write_all_fd(fd, payload)?;
    }
    Ok(())
}

enum ReadExact {
    Ok,
    Eof(usize),
    Err(std::io::Error),
}

impl ReadExact {
    fn describe(&self, what: &str, expected: usize) -> String {
        match self {
            ReadExact::Ok => String::new(),
            ReadExact::Eof(0) => "closed (EOF)".to_string(),
            ReadExact::Eof(got) => format!("closed mid-{what} ({got}/{expected} bytes)"),
            ReadExact::Err(err) => format!("{what} read failed: {err}"),
        }
    }
}

fn read_fd(fd: libc::c_int, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let r = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if r < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(r as usize);
    }
}

fn read_exact_fd(fd: libc::c_int, buf: &mut [u8]) -> ReadExact {
    let mut off = 0;
    while off < buf.len() {
        match read_fd(fd, &mut buf[off..]) {
            Ok(0) => return ReadExact::Eof(off),
            Ok(n) => off += n,
            Err(err) => return ReadExact::Err(err),
        }
    }
    ReadExact::Ok
}

fn op_pty(sock: &Sock, req: &Json) {
    let framed = req.get("framed").and_then(Json::as_bool).unwrap_or(false);
    send_header(
        sock,
        if framed { "{\"pty\":true,\"framed\":true}" } else { "{\"pty\":true}" },
    );
    let master = match open_pty_master() {
        Ok(m) => m,
        Err(e) => return note(format_args!("pty: {e}")),
    };
    let slave_path = match pts_name(&master) {
        Ok(p) => p,
        Err(e) => return note(format_args!("pty: ptsname: {e}")),
    };
    if let (Some(rows), Some(cols)) = (
        req.get("rows").and_then(Json::as_i64).and_then(|v| u16::try_from(v).ok()),
        req.get("cols").and_then(Json::as_i64).and_then(|v| u16::try_from(v).ok()),
    ) {
        if rows > 0 && cols > 0 {
            set_winsize(master.as_raw_fd(), rows, cols);
        }
    }

    let cwd = req
        .get("cwd")
        .and_then(Json::as_str)
        .and_then(|s| CString::new(s).ok());
    // Pre-build argv and merged envp before fork() so the child stays strictly async-signal-safe.
    let mut merged_env: Vec<(Vec<u8>, Vec<u8>)> = std::env::vars_os()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    if let Some(e) = req.get("env") {
        for (k, v) in e.as_str_map() {
            let kb = k.into_bytes();
            let vb = v.into_bytes();
            if let Some(existing) = merged_env.iter_mut().find(|(ek, _)| *ek == kb) {
                existing.1 = vb;
            } else {
                merged_env.push((kb, vb));
            }
        }
    }
    let env_cstrs: Vec<CString> = merged_env
        .into_iter()
        .filter_map(|(mut k, v)| {
            k.push(b'=');
            k.extend_from_slice(&v);
            CString::new(k).ok()
        })
        .collect();
    let mut env_ptrs: Vec<*const libc::c_char> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let argv: Vec<CString> = req
        .get("argv")
        .and_then(Json::as_str_vec)
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| vec!["/bin/bash".into(), "-l".into()])
        .into_iter()
        .filter_map(|s| CString::new(s).ok())
        .collect();
    if argv.is_empty() {
        return note("pty: empty argv");
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    // SAFETY: child calls only async-signal-safe libc functions and exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return note(format_args!("pty: fork: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        unsafe {
            libc::setsid();
            let slave = libc::open(slave_path.as_ptr(), libc::O_RDWR);
            if slave < 0 {
                libc::_exit(127);
            }
            libc::ioctl(slave, libc::TIOCSCTTY as libc::c_ulong, 0);
            libc::dup2(slave, 0);
            libc::dup2(slave, 1);
            libc::dup2(slave, 2);
            if slave > 2 {
                libc::close(slave);
            }
            libc::close(master.as_raw_fd());
            if let Some(dir) = cwd.as_ref() {
                libc::chdir(dir.as_ptr());
            }
            libc::execvpe(argv_ptrs[0], argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    let mfd = master.as_raw_fd();
    let sfd = sock.0.as_raw_fd();
    let mut buf = [0u8; BUF];
    let mut host_alive = true;
    let mut host_lost = |reason: std::fmt::Arguments| {
        note(format_args!("pty (pid {pid}): {reason}"));
        host_alive = false;
        unsafe { libc::kill(pid, libc::SIGHUP) };
    };
    const POLL_READY: libc::c_short =
        libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
    'relay: loop {
        let mut fds = [
            libc::pollfd { fd: mfd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: sfd, events: libc::POLLIN, revents: 0 },
        ];
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            note(format_args!("pty (pid {pid}): poll failed: {err}"));
            break;
        }
        if fds[0].revents & POLL_READY != 0 {
            let n = match read_fd(mfd, &mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    // EIO on the PTY master is normal on Linux once the slave side closes.
                    if err.raw_os_error() != Some(libc::EIO) {
                        note(format_args!("pty (pid {pid}): master read failed: {err}"));
                    }
                    break;
                }
            };
            let res = if framed {
                send_pty_frame(sfd, PTY_DATA, &buf[..n])
            } else {
                write_all_fd(sfd, &buf[..n])
            };
            if let Err(err) = res {
                host_lost(format_args!("vsock write failed: {err}"));
                break 'relay;
            }
        }
        if fds[1].revents & POLL_READY != 0 {
            if framed {
                let mut hdr = [0u8; 5];
                let r = read_exact_fd(sfd, &mut hdr);
                if !matches!(r, ReadExact::Ok) {
                    host_lost(format_args!("host vsock {}", r.describe("header", 5)));
                    break;
                }
                let kind = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if len > MAX_PTY_FRAME {
                    host_lost(format_args!("oversized host frame ({len} > {MAX_PTY_FRAME})"));
                    break;
                }
                let mut payload = vec![0u8; len];
                if len > 0 {
                    let r = read_exact_fd(sfd, &mut payload);
                    if !matches!(r, ReadExact::Ok) {
                        host_lost(format_args!("host vsock {}", r.describe("payload", len)));
                        break;
                    }
                }
                if kind == PTY_DATA {
                    if let Err(err) = write_all_fd(mfd, &payload) {
                        note(format_args!("pty (pid {pid}): master write failed: {err}"));
                        break 'relay;
                    }
                } else if kind == PTY_RESIZE && payload.len() == 4 {
                    let rows = u16::from_be_bytes([payload[0], payload[1]]);
                    let cols = u16::from_be_bytes([payload[2], payload[3]]);
                    if rows > 0 && cols > 0 {
                        set_winsize(mfd, rows, cols);
                    }
                }
            } else {
                let n = match read_fd(sfd, &mut buf) {
                    Ok(0) => {
                        host_lost(format_args!("host vsock closed (EOF)"));
                        break;
                    }
                    Ok(n) => n,
                    Err(err) => {
                        host_lost(format_args!("host vsock read failed: {err}"));
                        break;
                    }
                };
                if let Err(err) = write_all_fd(mfd, &buf[..n]) {
                    note(format_args!("pty (pid {pid}): master write failed: {err}"));
                    break 'relay;
                }
            }
        }
    }

    if !host_alive {
        // Close PTY master before waiting so the slave sees hangup immediately.
        drop(master);
    }

    let mut status: libc::c_int = 0;
    loop {
        let wp = unsafe { libc::waitpid(pid, &mut status, 0) };
        if wp < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
    if libc::WIFSIGNALED(status) {
        note(format_args!(
            "pty (pid {pid}): child terminated by signal {}",
            libc::WTERMSIG(status)
        ));
    }
    if framed && host_alive {
        let code: i32 = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            -1
        };
        if let Err(err) = send_pty_frame(sfd, PTY_EXIT, &code.to_be_bytes()) {
            note(format_args!("pty (pid {pid}): failed to send PTY_EXIT ({code}): {err}"));
        }
    }
}

fn write_all_fd(fd: libc::c_int, buf: &[u8]) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let w = unsafe { libc::write(fd, buf[off..].as_ptr().cast(), buf.len() - off) };
        if w < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if w == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write returned 0 bytes",
            ));
        }
        off += w as usize;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommand entry
// ---------------------------------------------------------------------------

pub(crate) fn cmd_agent(argv: &[String]) -> Result<(), Fail> {
    let mut port = AGENT_PORT;
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--port" => {
                port = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Fail::usage("--port needs a number"))?;
            }
            other => return Err(Fail::usage(format!("agent: unexpected argument {other:?}"))),
        }
    }

    let listener = vsock_listen(port)
        .map_err(|e| Fail::runtime(format!("agent: listen on vsock {port}: {e}")))?;

    if let Ok(mut console) = std::fs::OpenOptions::new().write(true).open("/dev/console") {
        let _ = writeln!(console, "ownenv-guest agent listening on vsock:{port}");
    }
    note(format_args!("agent listening on vsock:{port}"));

    loop {
        let (conn, _cid) = match vsock_accept(&listener) {
            Ok(accepted) => accepted,
            Err(e) => {
                note(format_args!("agent accept: {e}"));
                thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
        };
        if let Err(e) = thread::Builder::new().spawn(move || handle(Sock(conn))) {
            note(format_args!("agent: cannot spawn a handler thread: {e}"));
        }
    }
}
