//! Child operations (`sbx child <op> ...`).
//!
//! A tiny ops runner used by the kernel integration tests (and by sandboxed
//! descendants) to perform single file/network/environment operations and
//! report the raw errno as JSON, without depending on Python or a shell
//! pipeline. Runs with the *inherited* sandbox; never applies one.
//!
//! Exit codes:
//!   0  operation succeeded
//!   10 operation failed with EPERM (Seatbelt-style denial)
//!   20 operation failed with another error
//!   30 usage error
//!
//! A JSON diagnostic line is always printed to stdout.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use crate::json::Value;

const EPERM: i32 = 1;

pub fn run(op: &str, args: &[String]) -> i32 {
    let (target, res) = match op {
        "fs-read" => {
            let path = match args.first() {
                Some(p) => p.clone(),
                None => return usage("fs-read needs a path"),
            };
            (path.clone(), fs_read(&path))
        }
        "fs-write" => {
            let path = match args.first() {
                Some(p) => p.clone(),
                None => return usage("fs-write needs a path"),
            };
            (path.clone(), fs_write(&path))
        }
        "net-connect" => {
            let port = match args.first().and_then(|p| p.parse::<u16>().ok()) {
                Some(p) => p,
                None => return usage("net-connect needs a port number"),
            };
            (format!("127.0.0.1:{}", port), net_connect(port))
        }
        "env-get" => {
            let name = match args.first() {
                Some(p) => p.clone(),
                None => return usage("env-get needs a variable name"),
            };
            let val = std::env::var(&name);
            let (ok, err_msg) = match &val {
                Ok(_) => (true, None),
                Err(e) => (false, Some(e.to_string())),
            };
            let v = Value::Obj(vec![
                ("op".into(), Value::Str("env-get".into())),
                ("target".into(), Value::Str(name)),
                ("ok".into(), Value::Bool(ok)),
                ("errno".into(), Value::Null),
                (
                    "value".into(),
                    val.map(Value::Str).unwrap_or(Value::Str("(unset)".into())),
                ),
                (
                    "error".into(),
                    err_msg.map(Value::Str).unwrap_or(Value::Null),
                ),
            ]);
            println!("{}", v.to_json());
            return if ok { 0 } else { 20 };
        }
        "cwd" => {
            let cwd = std::env::current_dir();
            let is_ok = cwd.is_ok();
            let v = Value::Obj(vec![
                ("op".into(), Value::Str("cwd".into())),
                ("ok".into(), Value::Bool(is_ok)),
                ("errno".into(), Value::Null),
                (
                    "value".into(),
                    cwd.map(|p| Value::Str(p.to_string_lossy().into_owned()))
                        .unwrap_or(Value::Str("(getcwd failed)".into())),
                ),
            ]);
            println!("{}", v.to_json());
            return if is_ok { 0 } else { 20 };
        }
        _ => return usage(&format!("unknown op {:?}", op)),
    };

    let (ok, errno, msg) = match res {
        Ok(()) => (true, None, None),
        Err(e) => {
            let errno = e.raw_os_error();
            let msg = e.to_string();
            (false, errno, Some(msg))
        }
    };
    let v = Value::Obj(vec![
        ("op".into(), Value::Str(op.into())),
        ("target".into(), Value::Str(target)),
        ("ok".into(), Value::Bool(ok)),
        (
            "errno".into(),
            errno.map(|e| Value::Num(e as f64)).unwrap_or(Value::Null),
        ),
        ("error".into(), msg.map(Value::Str).unwrap_or(Value::Null)),
    ]);
    println!("{}", v.to_json());
    match (ok, errno) {
        (true, _) => 0,
        (false, Some(e)) if e == EPERM => 10,
        (false, Some(_)) => 20,
        // std sometimes reports errors without a raw errno (e.g. timeouts);
        // treat as non-denial failure
        (false, None) => 20,
    }
}

fn usage(msg: &str) -> i32 {
    eprintln!("sbx child: {}", msg);
    30
}

fn fs_read(path: impl AsRef<Path>) -> std::io::Result<()> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = [0u8; 1];
    f.read_exact(&mut buf)?; // force a data access, not just a stat
    Ok(())
}

fn fs_write(path: impl AsRef<Path>) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    f.write_all(b"sbx\n")?;
    Ok(())
}

fn net_connect(port: u16) -> std::io::Result<()> {
    let addr: SocketAddr = ("127.0.0.1", port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "no loopback address"))?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    s.write_all(b"sbx\n")?;
    Ok(())
}
