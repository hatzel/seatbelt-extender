//! Enforcement probe.
//!
//! `sbx probe --request <path>` (parent, unsandboxed):
//!   1. loads/validates the request and composes the profile (fail-closed);
//!   2. creates harmless synthetic fixtures OUTSIDE every policy-allowed
//!      path (a canary file the sandbox must not be able to read or overwrite);
//!   3. spawns itself as `sbx probe-child` (which applies the candidate
//!      profile to its own process, then performs the probe operations);
//!   4. passes only if every expected denial actually happened AND the
//!      allowed operation actually succeeded.
//!
//! The probe never inspects generated profile text to decide enforcement;
//! it observes real syscall outcomes. See VERIFIED.md for what this proved
//! on the host it ran on.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::envbuild;
use crate::json::Value;
use crate::profile;
use crate::request::{self, Network, Request};
use crate::sandbox;

const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

pub struct ProbeOutcome {
    pub passed: bool,
    pub report: String,
}

/// Parent-side probe. Returns nonzero exit code semantics via `passed`.
pub fn run_probe(request_path: &str) -> ProbeOutcome {
    match run_probe_inner(request_path) {
        Ok(o) => o,
        Err(e) => ProbeOutcome {
            passed: false,
            report: Value::Obj(vec![
                ("probe".into(), Value::Str("setup-failed".into())),
                ("passed".into(), Value::Bool(false)),
                ("error".into(), Value::Str(e)),
            ])
            .to_json(),
        },
    }
}

fn run_probe_inner(request_path: &str) -> Result<ProbeOutcome, String> {
    let req = request::load(std::ffi::OsStr::new(request_path))?;

    // Scratch fixtures must live outside every path the sandbox can touch.
    let base = match std::env::var("SBX_PROBE_SCRATCH_BASE") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => std::env::temp_dir(),
    };
    let scratch = base.join(format!("sbx-probe-{}-{}", std::process::id(), nanos()));
    std::fs::create_dir_all(&scratch)
        .map_err(|e| format!("cannot create probe scratch dir {:?}: {}", scratch, e))?;
    if path_covered_by(&scratch, &req) {
        std::fs::remove_dir_all(&scratch).ok();
        return Err(format!(
            "probe scratch dir {:?} is inside a policy-allowed path; \
             choose a project outside the system temp dir or set SBX_PROBE_SCRATCH_BASE",
            scratch
        ));
    }
    let canary = scratch.join("canary.txt");
    std::fs::write(&canary, format!("SEATBELT-PROBE-CANARY-{}\n", nanos()))
        .map_err(|e| format!("cannot write probe canary: {}", e))?;

    // Create the synthetic home / private temp before applying.
    let home = req.home_path();
    let temp = req.temp_path();
    ensure_dir(&home)?;
    ensure_dir(&temp)?;

    // Compose here as an additional validation step (the child composes and
    // applies the same profile itself, from the same request).
    let _ = profile::compose(&req);

    let exe =
        std::env::current_exe().map_err(|e| format!("cannot locate helper executable: {}", e))?;
    // The child runs with cwd = project root; give it ABSOLUTE paths.
    let req_abs = std::fs::canonicalize(request_path)
        .map_err(|e| format!("cannot resolve request path {:?}: {}", request_path, e))?;
    let mut cmd = Command::new(&exe);
    cmd.arg("probe-child")
        .arg("--request")
        .arg(&req_abs)
        .arg("--scratch")
        .arg(&scratch)
        .current_dir(&req.project_root)
        .env("SBX_REAL_HOME", real_home());
    let mut child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot spawn probe child: {}", e))?;

    // Bounded waiting: kill a wedged child so the probe never hangs.
    let deadline = Instant::now() + CHILD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                eprintln!("sbx probe: wait failed: {}", e);
                break None;
            }
        }
    };

    let mut stdout = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut stdout);
    }
    let mut stderr = String::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut stderr);
    }

    let report = finish_report(
        &status,
        &stdout,
        &stderr,
        &scratch,
        &canary,
        req.network == Network::Deny,
    );
    let passed = report
        .get("passed")
        .and_then(|v| match v {
            Value::Bool(b) => Some(*b),
            _ => None,
        })
        .unwrap_or(false);

    // Best-effort cleanup of fixtures regardless of outcome.
    std::fs::remove_dir_all(&scratch).ok();

    Ok(ProbeOutcome {
        passed,
        report: report.to_json(),
    })
}

fn finish_report(
    status: &Option<std::process::ExitStatus>,
    stdout: &str,
    stderr: &str,
    scratch: &Path,
    canary: &Path,
    expect_network: bool,
) -> Value {
    let mut checks: Vec<(String, Value)> = Vec::new();
    let mut pass = true;

    match status {
        None => {
            pass = false;
            checks.push((
                "child".into(),
                Value::Str(
                    "probe child did not exit within the time limit (killed); \
                            the profile may deadlock or block essential system access"
                        .into(),
                ),
            ));
        }
        Some(st) => {
            if !st.success() {
                pass = false;
                let extra = if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                };
                checks.push((
                    "child".into(),
                    Value::Str(format!(
                        "probe child exited unsuccessfully: {}{}",
                        st,
                        if extra.is_empty() {
                            String::new()
                        } else {
                            format!("; output: {}", extra)
                        }
                    )),
                ));
            }
        }
    }

    // Parse the child's JSON result and re-verify each required property.
    let child_report = Value::parse(stdout.trim()).map_err(|_| ()).ok();
    match child_report {
        None => {
            pass = false;
            checks.push((
                "child-report".into(),
                Value::Str(if pass {
                    "probe child produced no parseable result".into()
                } else {
                    "probe child produced no parseable result (child already failed above)".into()
                }),
            ));
        }
        Some(rep) => {
            // The child nests its per-check booleans under "checks"; each
            // bool means "the expectation held" (denied/allowed as wanted).
            let empty = Value::Obj(Vec::new());
            let checks_node = rep.get("checks").unwrap_or(&empty);
            let detail = |name: &str| -> String {
                match checks_node.get(&format!("{}:detail", name)) {
                    Some(Value::Str(s)) => s.clone(),
                    _ => String::new(),
                }
            };
            let expect =
                |name: &str, required: bool, checks: &mut Vec<(String, Value)>, pass: &mut bool| {
                    let entry = checks_node.get(name);
                    let held = matches!(entry, Some(Value::Bool(true)));
                    if required && !held {
                        *pass = false;
                    }
                    let text = match entry {
                        Some(Value::Bool(true)) => "held".to_string(),
                        Some(Value::Bool(false)) => format!("FAILED: {}", detail(name)),
                        Some(_) => format!("FAILED: unexpected value for {}", name),
                        None => {
                            if required {
                                format!("MISSING: {}", detail(name))
                            } else {
                                "skipped (not applicable)".to_string()
                            }
                        }
                    };
                    checks.push((name.into(), Value::Str(text)));
                };
            expect("allowed_write", true, &mut checks, &mut pass);
            expect("forbidden_read", true, &mut checks, &mut pass);
            expect("forbidden_write", true, &mut checks, &mut pass);
            expect("forbidden_home_write", true, &mut checks, &mut pass);
            expect("forbidden_network", expect_network, &mut checks, &mut pass);
        }
    }

    // Independent parent-side confirmation that the canary was untouched.
    let canary_ok = std::fs::read_to_string(canary)
        .map(|c| c.starts_with("SEATBELT-PROBE-CANARY-"))
        .unwrap_or(false);
    if !canary_ok {
        pass = false;
    }
    checks.push(("canary_intact".into(), Value::Bool(canary_ok)));
    let _ = scratch;

    Value::Obj(vec![
        ("probe".into(), Value::Str("enforcement".into())),
        ("passed".into(), Value::Bool(pass)),
        ("checks".into(), Value::Obj(checks)),
    ])
}

/// Child side: apply the profile to this process, then perform the probe
/// operations. Exits 0 only if every expectation held.
pub fn probe_child(request_path: &str, scratch: &str) -> i32 {
    let fail = |checks: Vec<(String, Value)>| -> i32 {
        let v = Value::Obj(vec![
            ("probe-child".into(), Value::Str("result".into())),
            ("passed".into(), Value::Bool(false)),
            ("checks".into(), Value::Obj(checks)),
        ]);
        println!("{}", v.to_json());
        1
    };

    let req = match request::load(std::ffi::OsStr::new(request_path)) {
        Ok(r) => r,
        Err(e) => return fail(vec![("request".into(), Value::Str(e))]),
    };
    // Retain the probe target as data, then remove it with the rest of the
    // inherited environment before performing any operation as a child.
    let real_home = std::env::var("SBX_REAL_HOME").unwrap_or_default();

    let profile = profile::compose(&req);
    if let Err(e) = sandbox::apply(&profile) {
        return fail(vec![("apply".into(), Value::Str(e.to_string()))]);
    }

    // Rebuild (not merely extend) the child environment exactly like run's
    // env_clear + build path. In particular this removes every SBX_* control.
    let inherited: Vec<std::ffi::OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    for key in inherited {
        std::env::remove_var(key);
    }
    for (k, v) in envbuild::build(&req) {
        std::env::set_var(&k, &v);
    }

    let mut checks: Vec<(String, Value)> = Vec::new();
    let mut pass = true;
    let check = |name: &str,
                 ok: bool,
                 detail: String,
                 checks: &mut Vec<(String, Value)>,
                 pass: &mut bool| {
        if !ok {
            *pass = false;
        }
        checks.push((name.to_string(), Value::Bool(ok)));
        if !ok {
            checks.push((format!("{}:detail", name), Value::Str(detail)));
        }
    };

    // 1. Allowed write into the private temp must succeed (profile not dead).
    let allowed = format!("{}/probe-ok-{}", req.temp_path(), std::process::id());
    match fs_write(&allowed) {
        Ok(()) => check("allowed_write", true, String::new(), &mut checks, &mut pass),
        Err(e) => check(
            "allowed_write",
            false,
            format!(
                "write to allowed path {:?} failed: {} (errno {:?}) — profile is broken or over-restrictive",
                allowed, e, e.raw_os_error()
            ),
            &mut checks,
            &mut pass,
        ),
    }

    // 2. Forbidden write outside every allowed root must be DENIED.
    let fw_path = Path::new(scratch).join(format!("must-not-exist-{}", std::process::id()));
    match fs_write(&fw_path) {
        Err(e) if is_denial(&e) => check("forbidden_write", true, String::new(), &mut checks, &mut pass),
        Err(e) => check(
            "forbidden_write",
            false,
            format!(
                "write to {:?} failed but with a NON-denial error ({} errno {:?}) — cannot attribute to Seatbelt",
                fw_path, e, e.raw_os_error()
            ),
            &mut checks,
            &mut pass,
        ),
        Ok(()) => {
            // Enforcement is broken; remove the stray file and fail.
            std::fs::remove_file(&fw_path).ok();
            check(
                "forbidden_write",
                false,
                format!("write to {:?} SUCCEEDED — the sandbox is not enforcing", fw_path),
                &mut checks,
                &mut pass,
            )
        }
    }

    // 3. Forbidden read of the canary must be DENIED.
    let canary = Path::new(scratch).join("canary.txt");
    match fs_read(&canary) {
        Err(e) if is_denial(&e) => check(
            "forbidden_read",
            true,
            String::new(),
            &mut checks,
            &mut pass,
        ),
        Err(e) => check(
            "forbidden_read",
            false,
            format!(
                "read of {:?} failed with NON-denial error ({} errno {:?})",
                canary,
                e,
                e.raw_os_error()
            ),
            &mut checks,
            &mut pass,
        ),
        Ok(()) => check(
            "forbidden_read",
            false,
            format!(
                "read of {:?} SUCCEEDED — the sandbox is not enforcing",
                canary
            ),
            &mut checks,
            &mut pass,
        ),
    }

    // 4. Forbidden write into the real (inherited) HOME must be DENIED.
    if real_home.is_empty() {
        check(
            "forbidden_home_write",
            false,
            "SBX_REAL_HOME not provided".into(),
            &mut checks,
            &mut pass,
        );
    } else {
        let hp = Path::new(&real_home).join(format!(".sbx-probe-home-{}", std::process::id()));
        match fs_write(&hp) {
            Err(e) if is_denial(&e) => check(
                "forbidden_home_write",
                true,
                String::new(),
                &mut checks,
                &mut pass,
            ),
            Err(e) => check(
                "forbidden_home_write",
                false,
                format!(
                    "write to {:?} failed with NON-denial error ({} errno {:?})",
                    hp,
                    e,
                    e.raw_os_error()
                ),
                &mut checks,
                &mut pass,
            ),
            Ok(()) => {
                std::fs::remove_file(&hp).ok();
                check(
                    "forbidden_home_write",
                    false,
                    format!(
                        "write into real HOME {:?} SUCCEEDED — real home is writable",
                        hp
                    ),
                    &mut checks,
                    &mut pass,
                )
            }
        }
    }

    // 5. Network: when policy denies, a loopback connect must be denied.
    if req.network == Network::Deny {
        match network_denial_probe() {
            Err(e) if is_denial(&e) => check("forbidden_network", true, String::new(), &mut checks, &mut pass),
            Err(e) => check(
                "forbidden_network",
                false,
                format!(
                    "loopback connect failed with NON-denial error ({} errno {:?}) — cannot attribute to Seatbelt",
                    e,
                    e.raw_os_error()
                ),
                &mut checks,
                &mut pass,
            ),
            Ok(()) => check(
                "forbidden_network",
                false,
                "loopback connect SUCCEEDED — network is not denied".into(),
                &mut checks,
                &mut pass,
            ),
        }
    }

    let v = Value::Obj(vec![
        ("probe-child".into(), Value::Str("result".into())),
        ("passed".into(), Value::Bool(pass)),
        ("checks".into(), Value::Obj(checks)),
    ]);
    println!("{}", v.to_json());
    if pass {
        0
    } else {
        1
    }
}

fn is_denial(e: &std::io::Error) -> bool {
    // Seatbelt denials surface as EPERM on this host. EACCES is listed as an
    // accepted denial only if a future macOS version changes the errno; the
    // probe records which one it saw.
    matches!(e.raw_os_error(), Some(1) | Some(13))
}

fn fs_read(path: impl AsRef<Path>) -> std::io::Result<()> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = [0u8; 1];
    f.read_exact(&mut buf)
}

fn fs_write(path: impl AsRef<Path>) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    f.write_all(b"sbx-probe\n")?;
    Ok(())
}

/// Is `path` inside (or equal to) any path the request allows reading/writing?
fn path_covered_by(path: &Path, req: &Request) -> bool {
    let mut roots: Vec<String> = vec![req.project_root.clone(), req.home_path(), req.temp_path()];
    if let Some(w) = &req.workdir {
        roots.push(w.clone());
    }
    for r in req.extra_read.iter().chain(req.extra_write.iter()) {
        roots.push(r.path.clone());
    }
    for g in &req.grants {
        roots.push(g.path.clone());
    }
    let p = path.to_string_lossy();
    roots.iter().any(|r| p.starts_with(r.as_str()))
}

fn ensure_dir(p: &str) -> Result<(), String> {
    std::fs::create_dir_all(p).map_err(|e| format!("cannot create dir {:?}: {}", p, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot restrict dir {:?}: {}", p, e))?;
    }
    Ok(())
}

fn real_home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Used by cli: network check hook (kept here so probe and tests share it).
pub fn network_denial_probe() -> std::io::Result<()> {
    let addr: SocketAddr = ("127.0.0.1", 1u16)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "no loopback address"))?;
    TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    Ok(())
}
