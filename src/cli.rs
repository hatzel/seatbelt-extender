//! CLI for the `sbx` helper executable.
//!
//! Explicit subcommands:
//!   run         --request <path> -- <argv0> [args...]   apply sandbox, exec argv
//!   compose     --request <path>                        print composed profile text
//!   probe       --request <path>                        run the enforcement probe
//!   probe-child --request <path> --scratch <dir>        internal probe child
//!   child       <op> ...                                internal ops runner
//!   version                                             print version/platform
//!
//! Any other argv is a shell replacement. With BOTH `SBX_REQUEST` and
//! `SBX_REAL_SHELL`, it execs `[SBX_REAL_SHELL, ...argv]` unchanged. This is
//! typically `sbx -c <command>`, but no shell argument form is special-cased.
//!
//! Exit codes:
//!   0        child exited 0 / probe passed
//!   other    child's exit status (128+n for signals) / probe failed with 1
//!   2        usage error, or request/profile error (fail-closed, nothing ran)
//!   3        sandbox initialization failed (fail-closed, nothing ran)
//!   127      exec failed after the sandbox was applied
//!
//! Neither execution mode rewrites or re-parses command text or arguments.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::envbuild;
use crate::json::Value;
use crate::ops;
use crate::probe;
use crate::profile;
use crate::request;
use crate::sandbox;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

const EXIT_POLICY: i32 = 2;
const EXIT_SANDBOX: i32 = 3;
const EXIT_EXEC: i32 = 127;

pub fn main_cli(args: Vec<OsString>) -> i32 {
    // Dispatch explicit native operations before consulting shim controls.
    // Inherited SBX_* variables must never change their meaning.
    if let Some(first) = args.first().and_then(|a| a.to_str()) {
        let rest: Vec<OsString> = args.iter().skip(1).cloned().collect();
        match first {
            "run" => return cmd_run(rest),
            "compose" => return cmd_compose(rest),
            "probe" => return cmd_probe(rest),
            "probe-child" => return cmd_probe_child(rest),
            "child" => return cmd_child(rest),
            "version" => return cmd_version(),
            _ => {}
        }
    }
    cmd_shim(args)
}

fn shell_control_error(message: &str) -> i32 {
    eprintln!(
        "sbx shim: {}; refusing to run the original shell\n\
         shell replacement requires absolute SBX_REQUEST and SBX_REAL_SHELL paths\n\
         explicit usage: sbx run|compose|probe|version ...",
        message
    );
    EXIT_POLICY
}

fn absolute_control(name: &str, value: &OsStr) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!("{} is empty", name));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!(
            "{} must be an absolute path (got {:?})",
            name, value
        ));
    }
    Ok(path)
}

fn validate_real_shell(path: &Path) -> Result<(), String> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("cannot access SBX_REAL_SHELL {:?}: {}", path, e))?;
    if !metadata.is_file() {
        return Err(format!("SBX_REAL_SHELL {:?} is not a regular file", path));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!("SBX_REAL_SHELL {:?} is not executable", path));
        }
    }
    Ok(())
}

fn cmd_shim(args: Vec<OsString>) -> i32 {
    let request = std::env::var_os("SBX_REQUEST");
    let real_shell = std::env::var_os("SBX_REAL_SHELL");
    let (request, real_shell) = match (request, real_shell) {
        (Some(request), Some(real_shell)) => (request, real_shell),
        (None, None) => return shell_control_error("SBX_REQUEST and SBX_REAL_SHELL are missing"),
        (None, Some(_)) => return shell_control_error("SBX_REQUEST is missing"),
        (Some(_), None) => return shell_control_error("SBX_REAL_SHELL is missing"),
    };
    let request = match absolute_control("SBX_REQUEST", &request) {
        Ok(path) => path,
        Err(e) => return shell_control_error(&e),
    };
    let real_shell = match absolute_control("SBX_REAL_SHELL", &real_shell) {
        Ok(path) => path,
        Err(e) => return shell_control_error(&e),
    };
    if let Err(e) = validate_real_shell(&real_shell) {
        return shell_control_error(&e);
    }

    // The real shell's argv[0] is SBX_REAL_SHELL itself. Every original arg
    // after sbx's argv[0] follows byte-for-byte; in particular no `--` or
    // extra shell flags are inserted and command text is never reconstructed.
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(real_shell.into_os_string());
    argv.extend(args);
    exec_confined(
        "shim",
        request.as_os_str(),
        &argv,
        WorkingDirectory::Preserve,
    )
}

fn get_opt(args: &[OsString], name: &str) -> Result<Option<OsString>, String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].to_string_lossy();
        if a == name {
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {}", name))?;
            return Ok(Some(v.clone()));
        }
        if let Some(eq) = a.strip_prefix(&format!("{}=", name)) {
            if !eq.is_empty() {
                return Ok(Some(OsString::from(eq)));
            }
        }
        i += 1;
    }
    Ok(None)
}

fn require_opt(args: &[OsString], name: &str, ctx: &str) -> Result<OsString, String> {
    match get_opt(args, name)? {
        Some(v) => Ok(v),
        None => Err(format!("sbx {}: missing {} <path>", ctx, name)),
    }
}

fn load_request(path: &OsStr) -> Result<request::Request, String> {
    request::load(path)
}

fn ensure_home_temp(req: &request::Request) -> Result<(), String> {
    for dir in [req.home_path(), req.temp_path()] {
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create sandbox dir {:?}: {}", dir, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("cannot restrict dir {:?}: {}", dir, e))?;
        }
    }
    Ok(())
}

/// Fail-closed guard: refuse any writable root that *is* the real HOME or
/// *contains* it (a project *inside* the home directory is fine).
fn guard_real_home(req: &request::Request) -> Result<(), String> {
    let real = match std::env::var("HOME") {
        Ok(h) if h.starts_with('/') && h != "/" => h,
        _ => return Ok(()), // unknown home; nothing to guard
    };
    let real = real.trim_end_matches('/').to_string();
    let mut writable: Vec<&str> = vec![&req.project_root];
    if let Some(w) = &req.workdir {
        writable.push(w);
    }
    for g in &req.grants {
        if g.read_write {
            writable.push(&g.path);
        }
    }
    for r in &req.extra_write {
        writable.push(&r.path);
    }
    for w in writable {
        if w == real || real.starts_with(&format!("{}/", w)) {
            return Err(format!(
                "refusing: writable root {:?} covers the real HOME directory {:?}",
                w, real
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum WorkingDirectory {
    /// Explicit `run` retains its original request-selected cwd behavior.
    Request,
    /// Shell replacement preserves OpenCode's actual process cwd.
    Preserve,
}

/// The single policy/apply/exec path used by both explicit `run` and the
/// shell shim. Keeping this shared is security-critical: neither mode may
/// drift on request validation, HOME guards, environment filtering, or apply.
fn exec_confined(
    context: &str,
    req_path: &OsStr,
    argv: &[OsString],
    cwd_mode: WorkingDirectory,
) -> i32 {
    if argv.is_empty() {
        eprintln!("sbx {}: empty execution argv", context);
        return EXIT_POLICY;
    }
    let req = match load_request(req_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sbx {}: invalid request: {}", context, e);
            return EXIT_POLICY;
        }
    };
    if let Err(e) = guard_real_home(&req) {
        eprintln!("sbx {}: {}", context, e);
        return EXIT_POLICY;
    }
    let mut required_dirs = vec![PathBuf::from(&req.project_root)];
    if let Some(workdir) = &req.workdir {
        required_dirs.push(PathBuf::from(workdir));
    }
    for root in required_dirs {
        if !root.is_dir() {
            eprintln!(
                "sbx {}: request root {:?} does not exist or is not a directory",
                context, root
            );
            return EXIT_POLICY;
        }
    }
    let cwd: PathBuf = match cwd_mode {
        WorkingDirectory::Request => match &req.workdir {
            Some(w) => PathBuf::from(w),
            None => PathBuf::from(&req.project_root),
        },
        WorkingDirectory::Preserve => match std::env::current_dir() {
            Ok(cwd) => cwd,
            Err(e) => {
                eprintln!(
                    "sbx {}: cannot determine current working directory: {}",
                    context, e
                );
                return EXIT_POLICY;
            }
        },
    };
    if !cwd.is_dir() {
        eprintln!(
            "sbx {}: working directory {:?} does not exist or is not a directory",
            context, cwd
        );
        return EXIT_POLICY;
    }
    if let Err(e) = ensure_home_temp(&req) {
        eprintln!("sbx {}: {}", context, e);
        return EXIT_POLICY;
    }
    let profile_text = profile::compose(&req);
    if let Err(e) = sandbox::apply(&profile_text) {
        eprintln!("sbx {}: sandbox initialization failed: {}", context, e);
        return EXIT_SANDBOX;
    }

    // From here on we are sandboxed. exec the requested argv exactly.
    let program = argv[0].clone();
    let mut cmd = std::process::Command::new(&program);
    cmd.args(&argv[1..]);
    cmd.env_clear();
    for (k, v) in envbuild::build(&req) {
        cmd.env(k, v);
    }
    cmd.current_dir(&cwd);
    #[cfg(unix)]
    {
        cmd.arg0(&program);
        let err = cmd.exec();
        eprintln!("sbx {}: exec of {:?} failed: {}", context, program, err);
        EXIT_EXEC
    }
    #[cfg(not(unix))]
    {
        eprintln!("sbx {}: exec requires a Unix platform", context);
        EXIT_SANDBOX
    }
}

fn cmd_run(args: Vec<OsString>) -> i32 {
    let req_path = match require_opt(&args, "--request", "run") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return EXIT_POLICY;
        }
    };
    // Everything after the first bare "--" is the child argv, verbatim.
    let sep = args.iter().position(|a| a == "--");
    let argv: Vec<OsString> = match sep {
        Some(i) => args[i + 1..].to_vec(),
        None => {
            eprintln!("sbx run: missing \"--\" separator before the command");
            return EXIT_POLICY;
        }
    };
    if argv.is_empty() {
        eprintln!("sbx run: empty command after \"--\"");
        return EXIT_POLICY;
    }
    exec_confined("run", &req_path, &argv, WorkingDirectory::Request)
}

fn cmd_compose(args: Vec<OsString>) -> i32 {
    let req_path = match require_opt(&args, "--request", "compose") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return EXIT_POLICY;
        }
    };
    match load_request(&req_path) {
        Ok(req) => {
            print!("{}", profile::compose(&req));
            0
        }
        Err(e) => {
            eprintln!("sbx compose: invalid request: {}", e);
            EXIT_POLICY
        }
    }
}

fn cmd_probe(args: Vec<OsString>) -> i32 {
    let req_path = match require_opt(&args, "--request", "probe") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return EXIT_POLICY;
        }
    };
    // Validate first so a bad request fails before any fixture work.
    if let Err(e) = load_request(&req_path) {
        eprintln!("sbx probe: invalid request: {}", e);
        return EXIT_POLICY;
    }
    let outcome = probe::run_probe(&req_path.to_string_lossy());
    if outcome.passed {
        println!("{}", outcome.report);
        0
    } else {
        // NativeHelper uses exit status alone as the enforcement signal.
        // Failure diagnostics belong on stderr, never a success-like stdout.
        eprintln!("{}", outcome.report);
        1
    }
}

fn cmd_probe_child(args: Vec<OsString>) -> i32 {
    let req_path = match require_opt(&args, "--request", "probe-child") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return EXIT_POLICY;
        }
    };
    let scratch = match require_opt(&args, "--scratch", "probe-child") {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => {
            eprintln!("{}", e);
            return EXIT_POLICY;
        }
    };
    probe::probe_child(&req_path.to_string_lossy(), &scratch)
}

fn cmd_child(args: Vec<OsString>) -> i32 {
    let (op, rest) = match args.first() {
        Some(a) => (a.to_string_lossy().into_owned(), args[1..].to_vec()),
        None => {
            eprintln!("sbx child: missing operation");
            return 30;
        }
    };
    let args: Vec<String> = rest
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    ops::run(&op, &args)
}

fn cmd_version() -> i32 {
    let v = Value::Obj(vec![
        ("name".into(), Value::Str("sbx".into())),
        (
            "version".into(),
            Value::Str(env!("CARGO_PKG_VERSION").into()),
        ),
        ("os".into(), Value::Str(std::env::consts::OS.into())),
        (
            "libsandbox_api".into(),
            Value::Str("modern (sandbox_apply/sandbox_compile_string)".into()),
        ),
    ]);
    println!("{}", v.to_json());
    0
}
