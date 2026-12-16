//! Kernel integration tests: REAL Seatbelt enforcement on this macOS host.
//!
//! Every test here is `#[cfg(target_os = "macos")]` (whole file) and spawns
//! the actual `sbx` helper against real fixtures. All fixture activity stays
//! under `target/itest/` inside this workspace; "secrets" are fake; network
//! is loopback-only; background processes are bounded-waited and cleaned up.
//!
//! Unit tests (profile generation, validation, env building) live inline in
//! `src/*.rs`; everything here exercises the kernel.

use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seatbelt_extender::json::Value;

// ---------------------------------------------------------------- helpers --

fn sbx_path() -> &'static str {
    env!("CARGO_BIN_EXE_sbx")
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn jstr(s: &str) -> String {
    let mut out = String::new();
    seatbelt_extender::json::write_json_string(s, &mut out);
    out
}

struct Fixtures {
    root: PathBuf,
    project: PathBuf,
    outside: PathBuf,
}

impl Fixtures {
    fn new(test: &str) -> Fixtures {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/itest")
            .join(format!("{}-{}-{}", test, std::process::id(), nanos()));
        std::fs::create_dir_all(&root).unwrap();
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        Fixtures {
            root,
            project,
            outside,
        }
    }

    /// The helper must be executable from *inside* the sandbox for
    /// descendant tests, so a copy lives inside the (writable) project. In
    /// production the shim binary plays the same role.
    fn install_helper(&self) -> PathBuf {
        let dir = self.project.join(".sandbox/bin");
        std::fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("sbx");
        std::fs::copy(sbx_path(), &dst).unwrap();
        dst
    }

    fn file(&self, rel: &[&str], content: &str) -> PathBuf {
        let mut p = self.root.clone();
        for c in rel {
            p.push(c);
        }
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content).unwrap();
        p
    }

    /// The request file itself lives OUTSIDE the project so the child cannot
    /// rewrite its own policy. `deny_extra` paths are appended to the
    /// default deny_read list; `network` is "deny" or "allow".
    fn request_body(&self, deny_extra: &[&Path], network: &str) -> String {
        let mut deny: Vec<String> = vec![
            self.project.join(".env").to_string_lossy().into_owned(),
            self.project.join(".ssh").to_string_lossy().into_owned(),
            self.root.join("home-real").to_string_lossy().into_owned(),
            self.outside.join("vault").to_string_lossy().into_owned(),
        ];
        for p in deny_extra {
            deny.push(p.to_string_lossy().into_owned());
        }
        let deny: Vec<String> = deny.iter().map(|p| jstr(p)).collect();
        format!(
            r#"{{"version":1,
  "project_root":{},
  "deny_read":[{}],
  "network":"{}"}}
"#,
            jstr(&self.project.to_string_lossy()),
            deny.join(","),
            network
        )
    }

    fn write_request(&self, name: &str, deny_extra: &[&Path], network: &str) -> PathBuf {
        let p = self.root.join(format!("{}.json", name));
        std::fs::write(&p, self.request_body(deny_extra, network)).unwrap();
        p
    }

    fn default_request(&self, name: &str) -> PathBuf {
        self.write_request(name, &[], "deny")
    }

    fn allow_request(&self, name: &str) -> PathBuf {
        self.write_request(name, &[], "allow")
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run_sbx_env(req: &Path, argv: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(sbx_path());
    c.arg("run").arg("--request").arg(req).arg("--");
    for a in argv {
        c.arg(a);
    }
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn run_sbx(req: &Path, argv: &[&str]) -> Output {
    run_sbx_env(req, argv, &[])
}

fn shim_command(req: &Path, real_shell: &Path, argv: &[&str]) -> Command {
    let mut command = Command::new(sbx_path());
    command
        .args(argv)
        .env("SBX_REQUEST", req)
        .env("SBX_REAL_SHELL", real_shell);
    command
}

/// Run a child op (`sbx child <op> <target>`) from inside the sandbox by
/// exec'ing the helper copy that lives inside the project.
fn child_op(req: &Path, helper: &Path, op: &str, target: &Path) -> Output {
    run_sbx(
        req,
        &[
            helper.to_str().unwrap(),
            "child",
            op,
            target.to_str().unwrap(),
        ],
    )
}

fn code(o: &Output) -> i32 {
    o.status
        .code()
        .unwrap_or_else(|| 128 + o.status.signal().unwrap_or(0))
}

fn stdout_s(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr_s(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn json_stdout(o: &Output) -> Value {
    Value::parse(stdout_s(o).trim())
        .unwrap_or_else(|e| panic!("stdout is not JSON: {}\n{}", e, stdout_s(o)))
}

/// Poll until `p` exists (bounded); returns its content.
fn wait_for_file(p: &Path, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(s) = std::fs::read_to_string(p) {
            return Some(s);
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ------------------------------------------------------------------ tests --

/// 1. Normal command execution preserves everything.
#[test]
fn run_preserves_command_semantics() {
    let fx = Fixtures::new("cmdsemantics");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    let _ = helper;

    // argv with spaces, metacharacters, tabs and quotes survives verbatim
    let out = run_sbx(
        &req,
        &[
            "/bin/echo",
            "hello; world",
            "$(date)",
            "a b\tc",
            "\"quoted\"",
        ],
    );
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert_eq!(stdout_s(&out), "hello; world $(date) a b\tc \"quoted\"\n");

    // child exit status propagates
    let out = run_sbx(&req, &["/bin/sh", "-c", "exit 7"]);
    assert_eq!(code(&out), 7);

    // cwd is the project root
    let out = run_sbx(&req, &["/bin/pwd"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert_eq!(stdout_s(&out).trim(), fx.project.to_str().unwrap());

    // stderr passes through
    let out = run_sbx(&req, &["/bin/sh", "-c", "echo oops >&2; exit 3"]);
    assert_eq!(code(&out), 3);
    assert!(
        stderr_s(&out).contains("oops"),
        "stderr: {}",
        stderr_s(&out)
    );

    // selected parent variables pass through; unknown ones do not
    let out = run_sbx_env(
        &req,
        &["/usr/bin/env"],
        &[("SBX_LEAKCANARY", "nope"), ("DYLD_PRINT_LIBRARIES", "1")],
    );
    assert_eq!(code(&out), 0);
    let env = stdout_s(&out);
    assert!(env.contains("PATH="), "env output: {}", env);
    assert!(!env.contains("SBX_LEAKCANARY"), "leaked var in env");
    assert!(!env.contains("DYLD_PRINT_LIBRARIES"), "leaked DYLD var");
}

/// 2. Reads/writes inside the project work (including nonexistent outputs).
#[test]
fn project_read_write_works() {
    let fx = Fixtures::new("projrw");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    fx.file(&["project", "ok.txt"], "public\n");

    let out = child_op(&req, &helper, "fs-write", &fx.project.join("newfile.txt"));
    assert_eq!(code(&out), 0, "json: {}", stdout_s(&out));
    let out = child_op(&req, &helper, "fs-read", &fx.project.join("newfile.txt"));
    assert_eq!(code(&out), 0, "json: {}", stdout_s(&out));

    // creating nested directories and files that do not exist yet
    let script = format!(
        "mkdir -p {p}/a/b && echo hi > {p}/a/b/f.txt && cat {p}/a/b/f.txt",
        p = fx.project.to_str().unwrap()
    );
    let out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert_eq!(stdout_s(&out).trim(), "hi");

    // listing the project works
    let out = run_sbx(&req, &["/bin/ls", fx.project.to_str().unwrap()]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert!(stdout_s(&out).contains("ok.txt"));
}

/// 3. Denied credential-like paths fail, including inside an allowed tree.
#[test]
fn denied_credential_reads_fail() {
    let fx = Fixtures::new("denycred");
    let helper = fx.install_helper();
    fx.file(&["project", "ok.txt"], "public\n");
    fx.file(&["project", ".env"], "FAKE_SECRET=not-a-real-credential\n");
    fx.file(&["project", ".ssh", "id_ed25519"], "FAKE KEY\n");
    fx.file(&["home-real", ".ssh", "id_rsa"], "FAKE KEY\n");
    fx.file(&["outside", "vault", "secret.txt"], "FAKE SECRET\n");
    // denied path nested INSIDE the allowed project tree
    fx.file(&["project", "sub", "secret", "f.txt"], "NESTED SECRET\n");
    fx.file(&["project", "sub", "ok.txt"], "NESTED OK\n");

    let req = fx.write_request(
        "req-nested",
        &[&fx.project.join("sub").join("secret")],
        "deny",
    );

    let reads = [
        (&fx.project.join(".env"), 10),
        (&fx.project.join(".ssh").join("id_ed25519"), 10),
        (&fx.root.join("home-real").join(".ssh").join("id_rsa"), 10),
        (&fx.outside.join("vault").join("secret.txt"), 10),
        (&fx.project.join("sub").join("secret").join("f.txt"), 10),
        // controls: allowed reads still work
        (&fx.project.join("ok.txt"), 0),
        (&fx.project.join("sub").join("ok.txt"), 0),
    ];
    for (path, want) in reads {
        let out = child_op(&req, &helper, "fs-read", path);
        assert_eq!(
            code(&out),
            want,
            "fs-read {:?}: exit {}\nstdout: {}\nstderr: {}",
            path,
            code(&out),
            stdout_s(&out),
            stderr_s(&out)
        );
    }
}

/// 4. Writes outside allowed roots fail; synthetic home/private temp work.
#[test]
fn write_containment() {
    let fx = Fixtures::new("writectrl");
    let req = fx.default_request("req");
    let helper = fx.install_helper();

    let cases = [
        // forbidden: outside every allowed root
        (&fx.outside.join("evil.txt"), 10),
        // the request file itself lives outside the project: untouchable
        (&fx.root.join("req.json"), 10),
        // allowed: synthetic home and private temp
        (&fx.project.join(".sandbox-home").join("f.txt"), 0),
        (&fx.project.join(".sandbox-tmp").join("f.txt"), 0),
        // allowed: inside the project
        (&fx.project.join("f.txt"), 0),
    ];
    for (path, want) in cases {
        let out = child_op(&req, &helper, "fs-write", path);
        assert_eq!(
            code(&out),
            want,
            "fs-write {:?}: exit {} json: {}",
            path,
            code(&out),
            stdout_s(&out)
        );
    }
    // climbing above the workspace: cd/pwd may work (getcwd needs metadata on
    // the ancestor chain — a documented trade-off), but data access and
    // writes above the workspace must fail
    let script = format!(
        "cd {p}/.. && cat {t} 2>/dev/null; echo x > {t2} 2>/dev/null; test ! -f {t2}",
        p = fx.project.to_str().unwrap(),
        t = fx.root.join("climb-canary.txt").to_str().unwrap(),
        t2 = fx.root.join("climb-write.txt").to_str().unwrap(),
    );
    let out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_eq!(
        code(&out),
        0,
        "data access above the workspace unexpectedly succeeded: {} {}",
        stdout_s(&out),
        stderr_s(&out)
    );
    assert!(
        !fx.root.join("climb-write.txt").exists(),
        "wrote above the workspace"
    );
}

/// 5. Children and grandchildren cannot exceed the parent's permissions,
///    including a detached (parent-exited) background descendant.
#[test]
fn descendants_inherit_restrictions() {
    let fx = Fixtures::new("inherit");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    let h = helper.to_str().unwrap();

    // grandchild via sh
    let out = run_sbx(
        &req,
        &[
            "/bin/sh",
            "-c",
            &format!(
                "{} child fs-write {}",
                h,
                fx.outside.join("g1.txt").to_str().unwrap()
            ),
        ],
    );
    assert_eq!(
        code(&out),
        10,
        "grandchild write outside: {}",
        stdout_s(&out)
    );

    let out = run_sbx(
        &req,
        &[
            "/bin/sh",
            "-c",
            &format!(
                "{} child fs-write {}",
                h,
                fx.project.join("g1ok.txt").to_str().unwrap()
            ),
        ],
    );
    assert_eq!(code(&out), 0, "grandchild write inside: {}", stdout_s(&out));

    // great-grandchild: sh -> sh -> helper
    let script = format!(
        "sh -c '{} child fs-write {}'",
        h,
        fx.outside.join("g2.txt").to_str().unwrap()
    );
    let out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_eq!(code(&out), 10, "great-grandchild: {}", stdout_s(&out));

    // detached background descendant (parent shell exits immediately);
    // bounded waiting, then cleanup via fixture teardown.
    let rc = fx.project.join("bg-rc.txt");
    let log = fx.project.join("bg-log.txt");
    let script = format!(
        "( {h} child fs-write {t} >{log} 2>&1; echo $? >{rc} ) &",
        h = h,
        t = fx.outside.join("bg.txt").to_str().unwrap(),
        log = log.to_str().unwrap(),
        rc = rc.to_str().unwrap(),
    );
    let out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_eq!(code(&out), 0, "backgrounding failed: {}", stderr_s(&out));
    let rcval = wait_for_file(&rc, Duration::from_secs(15))
        .unwrap_or_else(|| panic!("detached descendant never reported (timeout)"));
    assert_eq!(
        rcval.trim(),
        "10",
        "detached descendant escaped: log={}",
        stdout_s(&out)
    );
}

/// 6. A sandboxed child cannot invoke the helper (or sandbox-exec) to escape.
#[test]
fn cannot_re_sandbox_or_escape() {
    let fx = Fixtures::new("escape");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    let h = helper.to_str().unwrap();

    // invoking sbx run from inside the sandbox: sandbox_apply must refuse.
    // The child must be able to READ the request, so use a copy inside the
    // project (policy-file immutability is covered by write_containment).
    let req_copy_src = std::fs::read(&req).unwrap();
    let req_copy = fx.project.join("escape-req.json");
    std::fs::write(&req_copy, req_copy_src).unwrap();
    let out = fx.file(&["project", "out.txt"], "");
    let err = fx.file(&["project", "err.txt"], "");
    let rc = fx.file(&["project", "rc.txt"], "");
    let script = format!(
        "{h} run --request {r} -- /bin/echo PWNED >{o} 2>{e}; echo $? >{rc}",
        h = h,
        r = req_copy.to_str().unwrap(),
        o = out.to_str().unwrap(),
        e = err.to_str().unwrap(),
        rc = rc.to_str().unwrap(),
    );
    let sh_out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_eq!(code(&sh_out), 0, "wrapper failed: {}", stderr_s(&sh_out));
    let rcval = std::fs::read_to_string(&rc).unwrap().trim().to_string();
    assert_ne!(
        rcval, "0",
        "sbx run unexpectedly succeeded inside the sandbox"
    );
    assert!(
        std::fs::read_to_string(&out).unwrap().trim().is_empty(),
        "command executed inside the sandbox via re-run!"
    );
    let errtxt = std::fs::read_to_string(&err).unwrap();
    assert!(
        // Either the real-HOME guard refuses the rebuilt environment, or the
        // kernel refuses the nested sandbox_apply. Both are fail-closed.
        errtxt.contains("sandbox_apply")
            || errtxt.contains("already sandboxed")
            || errtxt.contains("refusing"),
        "unexpected error text: {}",
        errtxt
    );

    // direct sandbox-exec with a permissive profile must also fail
    if Path::new("/usr/bin/sandbox-exec").exists() {
        let out2 = fx.file(&["project", "out2.txt"], "");
        let script = format!(
            "/usr/bin/sandbox-exec -p '(version 1)(allow default)' /bin/echo PWNED2 >{o} 2>&1; echo $? >{rc}",
            o = out2.to_str().unwrap(),
            rc = rc.to_str().unwrap(),
        );
        let sh_out = run_sbx(&req, &["/bin/sh", "-c", &script]);
        assert_eq!(code(&sh_out), 0);
        let rcval = std::fs::read_to_string(&rc).unwrap().trim().to_string();
        let out2txt = std::fs::read_to_string(&out2).unwrap();
        assert_ne!(
            rcval, "0",
            "sandbox-exec with (allow default) SUCCEEDED inside the sandbox — ESCAPE"
        );
        assert!(
            !out2txt.contains("PWNED2"),
            "sandbox-exec escaped: {}",
            out2txt
        );
    } else {
        eprintln!("note: /usr/bin/sandbox-exec not present; sub-check skipped");
    }
}

/// 7. Environment is rebuilt around the synthetic home; the real inherited
///    HOME cannot be written through.
#[test]
fn env_rebuilt_and_real_home_unwritable() {
    let fx = Fixtures::new("envbuild");
    let req = fx.default_request("req");
    let helper = fx.install_helper();

    let out = run_sbx(&req, &["/usr/bin/env"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    let mut vars = std::collections::HashMap::new();
    for line in stdout_s(&out).lines() {
        if let Some((k, v)) = line.split_once('=') {
            vars.insert(k.to_string(), v.to_string());
        }
    }
    let home = fx
        .project
        .join(".sandbox-home")
        .to_str()
        .unwrap()
        .to_string();
    let temp = fx
        .project
        .join(".sandbox-tmp")
        .to_str()
        .unwrap()
        .to_string();
    let expect = [
        ("HOME", home.clone()),
        ("TMPDIR", format!("{}/", temp)),
        ("TEMP", temp.clone()),
        ("XDG_CACHE_HOME", format!("{}/.cache", home)),
        ("XDG_CONFIG_HOME", format!("{}/.config", home)),
        ("PIP_CACHE_DIR", format!("{}/.cache/pip", home)),
        ("CARGO_HOME", format!("{}/.cargo", home)),
        ("GOMODCACHE", format!("{}/go/pkg/mod", home)),
        ("GOPATH", format!("{}/go", home)),
        ("HF_HOME", format!("{}/.cache/huggingface", home)),
        ("npm_config_cache", format!("{}/.npm", home)),
    ];
    for (k, v) in expect {
        assert_eq!(
            vars.get(k).map(String::as_str),
            Some(v.as_str()),
            "env var {} wrong; full env:\n{}",
            k,
            stdout_s(&out)
        );
    }
    let real_home = std::env::var("HOME").unwrap();
    assert_ne!(
        vars.get("HOME").map(String::as_str),
        Some(real_home.as_str())
    );

    // inherited HOME must not be writable through
    let probe = Path::new(&real_home).join(format!(".sbx-itest-{}", std::process::id()));
    let out = child_op(&req, &helper, "fs-write", &probe);
    if code(&out) == 0 {
        std::fs::remove_file(&probe).ok();
        panic!("REAL HOME WAS WRITABLE: {}", probe.display());
    }
    assert_eq!(code(&out), 10, "json: {}", stdout_s(&out));
    assert!(!probe.exists(), "probe file appeared in real HOME");
}

/// 8. Adding a grant permits exactly the intended access on the next spawn;
///    omitting it denies again. No long-running profile mutation involved.
#[test]
fn grants_add_and_remove() {
    let fx = Fixtures::new("grants");
    let helper = fx.install_helper();
    fx.file(&["outside", "vault", "secret.txt"], "FAKE SECRET\n");
    std::fs::create_dir_all(fx.outside.join("vault2")).unwrap();

    let with_read = format!(
        r#"{{"version":1,"project_root":{},"network":"deny",
  "grants":[{{"path":{},"mode":"read"}}]}}"#,
        jstr(&fx.project.to_string_lossy()),
        jstr(
            &fx.outside
                .join("vault")
                .join("secret.txt")
                .to_string_lossy()
        ),
    );
    let with_rw = format!(
        r#"{{"version":1,"project_root":{},"network":"deny",
  "grants":[{{"path":{},"mode":"read-write"}}]}}"#,
        jstr(&fx.project.to_string_lossy()),
        jstr(&fx.outside.join("vault2").to_string_lossy()),
    );
    let req_grant = fx.root.join("grant.json");
    std::fs::write(&req_grant, &with_read).unwrap();
    let req_grant_rw = fx.root.join("grant-rw.json");
    std::fs::write(&req_grant_rw, &with_rw).unwrap();
    let req_plain = fx.default_request("plain");

    let secret = fx.outside.join("vault").join("secret.txt");
    // with the grant: allowed
    let out = child_op(&req_grant, &helper, "fs-read", &secret);
    assert_eq!(code(&out), 0, "granted read failed: {}", stdout_s(&out));
    // without the grant: denied again
    let out = child_op(&req_plain, &helper, "fs-read", &secret);
    assert_eq!(
        code(&out),
        10,
        "ungranted read succeeded: {}",
        stdout_s(&out)
    );

    let v2file = fx.outside.join("vault2").join("f.txt");
    let out = child_op(&req_grant_rw, &helper, "fs-write", &v2file);
    assert_eq!(code(&out), 0, "granted write failed: {}", stdout_s(&out));
    let out = child_op(&req_grant_rw, &helper, "fs-read", &v2file);
    assert_eq!(code(&out), 0, "granted rw read failed: {}", stdout_s(&out));
    let out = child_op(&req_plain, &helper, "fs-write", &v2file);
    assert_eq!(
        code(&out),
        10,
        "ungranted write succeeded: {}",
        stdout_s(&out)
    );
}

/// 9. Network deny blocks a loopback client; network allow permits it.
#[test]
fn network_deny_and_allow() {
    let fx = Fixtures::new("network");
    let req_deny = fx.default_request("deny");
    let req_allow = fx.allow_request("allow");
    let helper = fx.install_helper();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // deny: the connect must be blocked
    let out = child_op(
        &req_deny,
        &helper,
        "net-connect",
        Path::new(&port.to_string()),
    );
    let blocked = code(&out) == 10 || code(&out) == 20;
    assert!(
        blocked,
        "network deny did NOT block: exit {} json {}",
        code(&out),
        stdout_s(&out)
    );
    if code(&out) != 10 {
        eprintln!(
            "SEMANTIC SURPRISE: network deny produced a non-EPERM errno: {}",
            stdout_s(&out)
        );
    }

    // allow: the connect must succeed and reach the listener
    let out = child_op(
        &req_allow,
        &helper,
        "net-connect",
        Path::new(&port.to_string()),
    );
    assert_eq!(
        code(&out),
        0,
        "network allow connect failed: {} {}",
        stdout_s(&out),
        stderr_s(&out)
    );
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got = false;
    while Instant::now() < deadline {
        if let Ok((_s, _a)) = listener.accept() {
            got = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(got, "listener never saw the allowed connection");
}

/// 10. Symlinks, `..`, sibling-prefix confusion, and weird-but-valid path
///     characters neither bypass policy nor corrupt the profile.
#[test]
fn path_bypass_attempts() {
    let fx = Fixtures::new("bypass");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    fx.file(&["project", "ok.txt"], "public\n");
    fx.file(&["outside", "vault", "secret.txt"], "FAKE SECRET\n");

    // sibling with a confusable prefix
    let sibling = fx.root.join("project-evil");
    std::fs::create_dir_all(&sibling).unwrap();
    let out = child_op(&req, &helper, "fs-write", &sibling.join("f.txt"));
    assert_eq!(
        code(&out),
        10,
        "sibling-prefix write succeeded: {}",
        stdout_s(&out)
    );

    // symlink from inside the project to a denied target
    symlink(
        fx.outside.join("vault").join("secret.txt"),
        fx.project.join("evil-link"),
    )
    .unwrap();
    let out = child_op(&req, &helper, "fs-read", &fx.project.join("evil-link"));
    assert_eq!(
        code(&out),
        10,
        "symlink to denied target was followed (ESCAPE): json {}",
        stdout_s(&out)
    );

    // symlink to an allowed target still works
    symlink(fx.project.join("ok.txt"), fx.project.join("ok-link")).unwrap();
    let out = child_op(&req, &helper, "fs-read", &fx.project.join("ok-link"));
    assert_eq!(
        code(&out),
        0,
        "symlink to allowed target failed: {}",
        stdout_s(&out)
    );

    // unusual-but-valid path characters must not corrupt the profile
    let weird_dir = fx.project.join("we\"ird\\dir");
    std::fs::create_dir_all(&weird_dir).unwrap();
    let weird_file = weird_dir.join("f\"x\\y.txt");
    std::fs::write(&weird_file, "weird\n").unwrap();
    let out = child_op(&req, &helper, "fs-read", &weird_file);
    assert_eq!(
        code(&out),
        0,
        "weird-name read failed: {} stderr: {}",
        stdout_s(&out),
        stderr_s(&out)
    );
    let weird_new = weird_dir.join("g;x(p).txt");
    let out = child_op(&req, &helper, "fs-write", &weird_new);
    assert_eq!(
        code(&out),
        0,
        "weird-name write failed: {} stderr: {}",
        stdout_s(&out),
        stderr_s(&out)
    );

    let nl_file = fx.project.join("nl\nand\ttab.txt");
    std::fs::write(&nl_file, "nl\n").unwrap();
    let out = child_op(&req, &helper, "fs-read", &nl_file);
    assert_eq!(
        code(&out),
        0,
        "newline-name read failed: {} stderr: {}",
        stdout_s(&out),
        stderr_s(&out)
    );

    // unicode
    let uni = fx.project.join("café-日本.txt");
    std::fs::write(&uni, "u\n").unwrap();
    let out = child_op(&req, &helper, "fs-read", &uni);
    assert_eq!(
        code(&out),
        0,
        "unicode read failed: {} stderr: {}",
        stdout_s(&out),
        stderr_s(&out)
    );

    // `..`-traversal through the shell is stopped by the kernel
    let escape_target = fx.root.join("escape.txt");
    let script = format!(
        "cd {p}/.. && echo x >{t}",
        p = fx.project.to_str().unwrap(),
        t = escape_target.to_str().unwrap(),
    );
    let out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_ne!(code(&out), 0, "cd above workspace succeeded");
    assert!(!escape_target.exists(), "file written above the workspace");
}

/// 11. Guaranteed system utilities run under the baseline; optional runtimes
///     are capability-checked (but never silently skip a failure).
#[test]
fn baseline_system_utilities() {
    let fx = Fixtures::new("baseline");
    let req = fx.default_request("req");
    fx.file(&["project", "ok.txt"], "abc\n");
    let p = fx.project.to_str().unwrap();

    let script = format!(
        "set -e; echo hi; ls {p}; cat {p}/ok.txt; mkdir -p {p}/d1/d2; date >/dev/null; head -c 2 {p}/ok.txt; rm -rf {p}/d1",
        p = p
    );
    let out = run_sbx(&req, &["/bin/sh", "-c", &script]);
    assert_eq!(code(&out), 0, "stderr:\n{}", stderr_s(&out));
    assert!(stdout_s(&out).contains("hi"));

    // Seatbelt checks both /etc and its resolved /private/etc target. Reading
    // hosts proves the alias is not accidentally excluded by the baseline.
    let out = run_sbx(&req, &["/bin/cat", "/etc/hosts"]);
    assert_eq!(code(&out), 0, "/etc/hosts was not readable: {}", stderr_s(&out));

    for util in [
        "/bin/sh",
        "/bin/echo",
        "/bin/cat",
        "/bin/ls",
        "/bin/mkdir",
        "/bin/rm",
        "/bin/date",
    ] {
        let out = run_sbx(
            &req,
            &[
                "/bin/sh",
                "-c",
                &format!("{} --help >/dev/null 2>&1; true", util),
            ],
        );
        // executing the binary at all is the point; any exit status is fine,
        // a *sandbox* failure shows up as exec failure (127) from our helper
        assert_ne!(code(&out), 127, "exec of {} was denied", util);
    }

    // optional runtime: capability-check python3, but a FAILED run is a
    // failure, never a silent skip
    let py = Path::new("/usr/bin/python3");
    let py = if py.exists() {
        py
    } else {
        Path::new("/usr/local/bin/python3")
    };
    if py.exists() {
        let out = run_sbx(&req, &[py.to_str().unwrap(), "-c", "print('py-ok')"]);
        assert_eq!(
            code(&out),
            0,
            "python3 exists but failed under the baseline: exit {}\nstderr: {}",
            code(&out),
            stderr_s(&out)
        );
        assert!(stdout_s(&out).contains("py-ok"));
    } else {
        eprintln!("note: python3 not present on this host; optional check skipped");
    }

    // uv is commonly installed as a Homebrew symlink on Apple Silicon. Both
    // the link and its resolved Cellar target are under /opt/homebrew.
    let uv = Path::new("/opt/homebrew/bin/uv");
    if uv.exists() {
        let out = run_sbx(&req, &[uv.to_str().unwrap(), "--version"]);
        assert_eq!(
            code(&out),
            0,
            "Homebrew uv exists but failed under the baseline: exit {}\nstderr: {}",
            code(&out),
            stderr_s(&out)
        );
        assert!(
            stdout_s(&out).starts_with("uv "),
            "unexpected uv output: {}",
            stdout_s(&out)
        );
    } else {
        eprintln!("note: Homebrew uv not present on this host; optional check skipped");
    }

    // Node canonicalizes /opt itself during startup, not just /opt/homebrew.
    let node = Path::new("/opt/homebrew/bin/node");
    if node.exists() {
        let out = run_sbx(
            &req,
            &[node.to_str().unwrap(), "-e", "process.stdout.write('node-ok')"],
        );
        assert_eq!(
            code(&out),
            0,
            "Homebrew node exists but failed under the baseline: exit {}\nstderr: {}",
            code(&out),
            stderr_s(&out)
        );
        assert_eq!(stdout_s(&out), "node-ok");
    } else {
        eprintln!("note: Homebrew node not present on this host; optional check skipped");
    }
}

/// 12. Malformed JSON, invalid policy, and sandbox-init failures fail closed
///     and NEVER execute the requested command.
#[test]
fn fail_closed_never_executes() {
    let fx = Fixtures::new("failclosed");
    let _helper = fx.install_helper();

    let bad_requests: Vec<(&str, String)> = vec![
        ("malformed", "{oops".into()),
        ("version2", r#"{"version":2,"project_root":"/x"}"#.into()),
        (
            "unknown-key",
            r#"{"version":1,"project_root":"/x","hax":1}"#.into(),
        ),
        (
            "relative-root",
            r#"{"version":1,"project_root":"rel/path"}"#.into(),
        ),
        (
            "dotdot-path",
            r#"{"version":1,"project_root":"/x/../y"}"#.into(),
        ),
        (
            "bad-network",
            r#"{"version":1,"project_root":"/x/y","network":"sometimes"}"#.into(),
        ),
        (
            "bad-grant",
            r#"{"version":1,"project_root":"/x/y","grants":[{"path":"/a","mode":"admin"}]}"#.into(),
        ),
        (
            "bad-match",
            r#"{"version":1,"project_root":"/x/y","deny_read":[{"path":"/a","match":"glob"}]}"#
                .into(),
        ),
        (
            "missing-root-dir",
            r#"{"version":1,"project_root":"/nonexistent-sbx-root-xyz"}"#.into(),
        ),
        (
            "home-equals-root",
            r#"{"version":1,"project_root":"/x/y","home":"/x/y"}"#.into(),
        ),
    ];

    for (name, body) in &bad_requests {
        let req = fx.root.join(format!("{}.json", name));
        std::fs::write(&req, body).unwrap();
        let out = run_sbx(&req, &["/bin/echo", "CANARY"]);
        assert_ne!(code(&out), 0, "request {:?} unexpectedly ran", name);
        assert!(
            stdout_s(&out).is_empty(),
            "request {:?} executed the command despite being invalid: {}",
            name,
            stdout_s(&out)
        );
        assert!(
            !stderr_s(&out).is_empty(),
            "request {:?} gave no diagnostic",
            name
        );
    }

    // missing request file
    let out = run_sbx(
        Path::new("/nonexistent-sbx-req.json"),
        &["/bin/echo", "CANARY"],
    );
    assert_ne!(code(&out), 0);
    assert!(stdout_s(&out).is_empty());

    // missing "--" separator / empty argv
    let mut c = Command::new(sbx_path());
    c.args(["run", "--request"]).arg(fx.default_request("ok"));
    c.arg("/bin/echo").arg("CANARY");
    let out = c.output().unwrap();
    assert_ne!(code(&out), 0);
    assert!(stdout_s(&out).is_empty(), "argv leaked: {}", stdout_s(&out));

    let req = fx.default_request("ok");
    let out = run_sbx(&req, &[]);
    assert_ne!(code(&out), 0);
    assert!(stdout_s(&out).is_empty());

    // Feature-gated initialization failure seam: fail closed, command never runs.
    #[cfg(feature = "test-overrides")]
    {
        let out = run_sbx_env(
            &req,
            &["/bin/echo", "CANARY"],
            &[("SBX_FORCE_INIT_FAILURE", "1")],
        );
        assert_eq!(code(&out), 3, "expected exit 3 from forced init failure");
        assert!(
            stdout_s(&out).is_empty(),
            "command ran despite init failure"
        );
        assert!(
            stderr_s(&out).contains("SBX_FORCE_INIT_FAILURE"),
            "stderr: {}",
            stderr_s(&out)
        );
    }
}

/// 13. The enforcement probe passes on an enforcing profile and DETECTS a
///     non-enforcing one (via the test seam), on real kernel outcomes.
#[test]
fn probe_detects_enforcement() {
    let fx = Fixtures::new("probe");
    let req = fx.default_request("req");
    let scratch_base = fx.outside.to_str().unwrap().to_string();

    // good profile → probe passes; both forbidden ops really denied
    let out = Command::new(sbx_path())
        .args(["probe", "--request"])
        .arg(&req)
        .env("SBX_PROBE_SCRATCH_BASE", &scratch_base)
        .output()
        .unwrap();
    assert_eq!(
        code(&out),
        0,
        "probe failed on enforcing profile:\n{}\n{}",
        stdout_s(&out),
        stderr_s(&out)
    );
    let rep = json_stdout(&out);
    assert_eq!(
        rep.get("passed"),
        Some(&Value::Bool(true)),
        "report: {}",
        rep.to_json()
    );
    for check in [
        "allowed_write",
        "forbidden_read",
        "forbidden_write",
        "forbidden_home_write",
        "forbidden_network",
    ] {
        assert_eq!(
            rep.get("checks").and_then(|c| c.get(check)),
            Some(&Value::Str("held".into())),
            "check {} not held in report {}",
            check,
            rep.to_json()
        );
    }

    // allow-network policy: network check is skipped, probe still passes
    let req_allow = fx.allow_request("allow");
    let out = Command::new(sbx_path())
        .args(["probe", "--request"])
        .arg(&req_allow)
        .env("SBX_PROBE_SCRATCH_BASE", &scratch_base)
        .output()
        .unwrap();
    assert_eq!(
        code(&out),
        0,
        "probe failed with network=allow:\n{}\n{}",
        stdout_s(&out),
        stderr_s(&out)
    );

    // Feature-gated non-enforcing profile → probe must FAIL with diagnostics.
    // HOME is synthetic here because the deliberately permissive profile lets
    // the probe's negative HOME check create (and immediately remove) its file.
    #[cfg(feature = "test-overrides")]
    {
        std::fs::create_dir_all(fx.root.join("home-real")).unwrap();
        let out = Command::new(sbx_path())
            .args(["probe", "--request"])
            .arg(&req)
            .env("HOME", fx.root.join("home-real"))
            .env("SBX_PROBE_SCRATCH_BASE", &scratch_base)
            .env("SBX_ALLOW_ALL_PROFILE", "1")
            .output()
            .unwrap();
        assert_ne!(code(&out), 0, "probe PASSED on a non-enforcing profile!");
        assert!(
            stdout_s(&out).is_empty(),
            "failure diagnostics leaked to stdout"
        );
        let report = format!("{}{}", stdout_s(&out), stderr_s(&out));
        assert!(
            report.contains("forbidden_write") || report.contains("forbidden_read"),
            "probe diagnostics do not name the failed checks: {}",
            report
        );
    }
}

/// 14. Profile generation is deterministic (end-to-end through the CLI).
#[test]
fn compose_is_deterministic_end_to_end() {
    let fx = Fixtures::new("determinism");
    let req = fx.default_request("req");

    let compose = |r: &Path| {
        Command::new(sbx_path())
            .args(["compose", "--request"])
            .arg(r)
            .output()
            .unwrap()
    };
    let a = compose(&req);
    let b = compose(&req);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(code(&a), 0, "stderr: {}", stderr_s(&a));

    // same content, different key order in the file → same profile
    let reordered = format!(
        r#"{{"grants":[],"network":"deny","deny_read":[{},{},{},{}],"project_root":{},"version":1}}"#,
        jstr(&fx.project.join(".env").to_string_lossy()),
        jstr(&fx.project.join(".ssh").to_string_lossy()),
        jstr(&fx.root.join("home-real").to_string_lossy()),
        jstr(&fx.outside.join("vault").to_string_lossy()),
        jstr(&fx.project.to_string_lossy()),
    );
    let req2 = fx.root.join("req2.json");
    std::fs::write(&req2, reordered).unwrap();
    let c = compose(&req2);
    assert_eq!(c.stdout, a.stdout, "key order changed the profile");

    // different policy → different profile
    let d = compose(&fx.allow_request("allow"));
    assert_ne!(d.stdout, a.stdout);
}

/// Shell replacement executes the real shell with byte-identical argv and
/// preserves cwd/stdout/stderr/status, including non-`-c` argv forms.
#[test]
fn shim_preserves_shell_argv_bytes_cwd_and_status() {
    let fx = Fixtures::new("shimargv");
    let req = fx.default_request("req");
    let nested = fx.project.join("nested cwd");
    std::fs::create_dir_all(&nested).unwrap();

    let script = concat!(
        "printf 'stdout begin\\n'\n",
        "printf '%s\\n' 'literal;$(not-a-command)\"\\'\n",
        "printf '<%s>|<%s>|<%s>\\n' \"$0\" \"$1\" \"$2\"\n",
        "printf 'cwd='; pwd\n",
        "printf 'stderr:line one\\nline two\\tend\\n' >&2\n",
        "exit 23"
    );
    let argv = [
        "-c",
        script,
        "custom zero",
        "spaces;$(still-literal)",
        "line one\n\t\"quoted\"",
    ];
    let expected = Command::new("/bin/sh")
        .args(argv)
        .current_dir(&nested)
        .output()
        .unwrap();
    assert_eq!(code(&expected), 23);
    let actual = shim_command(&req, Path::new("/bin/sh"), &argv)
        .current_dir(&nested)
        .output()
        .unwrap();
    assert_eq!(code(&actual), 23, "stderr: {}", stderr_s(&actual));
    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.stderr, expected.stderr);
    assert!(stdout_s(&actual).contains("<custom zero>|<spaces;$(still-literal)>|"));
    assert!(stdout_s(&actual).ends_with(&format!("cwd={}\n", nested.display())));
    assert_eq!(actual.stderr, b"stderr:line one\nline two\tend\n");

    // Combined flags and sh's `-c name args...` form are forwarded untouched.
    let argv = [
        "-ec",
        "printf 'flags:%s\\n' \"$1\"; exit 9",
        "zero",
        "two words",
    ];
    let expected = Command::new("/bin/sh")
        .args(argv)
        .current_dir(&fx.project)
        .output()
        .unwrap();
    let actual = shim_command(&req, Path::new("/bin/sh"), &argv)
        .current_dir(&fx.project)
        .output()
        .unwrap();
    assert_eq!(code(&actual), 9);
    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.stderr, expected.stderr);

    // OsString arguments are forwarded without a lossy UTF-8 round trip.
    {
        use std::os::unix::ffi::OsStringExt;
        let argv = vec![
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from("printf '%s' \"$1\""),
            std::ffi::OsString::from("zero"),
            std::ffi::OsString::from_vec(vec![b'a', 0x80, b'b']),
        ];
        let expected = Command::new("/bin/sh")
            .args(&argv)
            .current_dir(&fx.project)
            .output()
            .unwrap();
        let actual = Command::new(sbx_path())
            .args(&argv)
            .current_dir(&fx.project)
            .env("SBX_REQUEST", &req)
            .env("SBX_REAL_SHELL", "/bin/sh")
            .output()
            .unwrap();
        assert_eq!(code(&actual), 0, "stderr: {}", stderr_s(&actual));
        assert_eq!(actual.stdout, vec![b'a', 0x80, b'b']);
        assert_eq!(actual.stdout, expected.stdout);
        assert_eq!(actual.stderr, expected.stderr);
    }

    // Script-file argv (no `-c` at all) is also a valid shell invocation.
    let shell_script = fx.file(
        &["project", "script with spaces.sh"],
        "printf 'script:%s:%s\\n' \"$0\" \"$1\"\nexit 6\n",
    );
    let argv = [shell_script.to_str().unwrap(), "arg;$(not-run)"];
    let expected = Command::new("/bin/sh")
        .args(argv)
        .current_dir(&fx.project)
        .output()
        .unwrap();
    let actual = shim_command(&req, Path::new("/bin/sh"), &argv)
        .current_dir(&fx.project)
        .output()
        .unwrap();
    assert_eq!(code(&actual), 6, "stderr: {}", stderr_s(&actual));
    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.stderr, expected.stderr);
}

/// Shim mode uses the same deny-by-default policy and strict environment
/// rebuild as explicit run mode.
#[test]
fn shim_enforces_policy_and_removes_every_sbx_variable() {
    let fx = Fixtures::new("shimpolicy");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    fx.file(&["project", ".env"], "SHIM_FAKE_SECRET=not-real\n");
    fx.file(&["outside", "vault", "secret.txt"], "OUTSIDE_FAKE_SECRET\n");

    let inside = fx.project.join("shim-created.txt");
    let outside_write = fx.outside.join("shim-must-not-exist.txt");
    let script = format!(
        "printf shim-ok > {inside} || exit 31; \
         {h} child fs-read {dotenv} >/dev/null 2>&1; test $? -eq 10 || exit 32; \
         {h} child fs-read {secret} >/dev/null 2>&1; test $? -eq 10 || exit 33; \
         {h} child fs-write {outside} >/dev/null 2>&1; test $? -eq 10 || exit 34; \
         test ! -e {outside} || exit 35; printf policy-ok",
        inside = inside.display(),
        h = helper.display(),
        dotenv = fx.project.join(".env").display(),
        secret = fx.outside.join("vault/secret.txt").display(),
        outside = outside_write.display(),
    );
    let out = shim_command(&req, Path::new("/bin/sh"), &["-c", &script])
        .current_dir(&fx.project)
        .output()
        .unwrap();
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout_s(&out),
        stderr_s(&out)
    );
    assert_eq!(stdout_s(&out), "policy-ok");
    assert_eq!(std::fs::read_to_string(inside).unwrap(), "shim-ok");
    assert!(!outside_write.exists());

    let out = shim_command(&req, Path::new("/bin/sh"), &["-c", "exec /usr/bin/env"])
        .current_dir(&fx.project)
        .env("SBX_LEAKCANARY", "do-not-leak")
        .env("SBX_FUTURE_CONTROL", "also-do-not-leak")
        .env("SBX_PROBE_SCRATCH_BASE", "/not/a/child/value")
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    let environment = stdout_s(&out);
    let leaked: Vec<&str> = environment
        .lines()
        .filter(|line| line.starts_with("SBX_"))
        .collect();
    assert!(leaked.is_empty(), "control variables leaked: {:?}", leaked);
}

/// Missing, partial, relative, nonexistent, malformed and unusable shim
/// controls all fail before a canary command can run.
#[test]
fn shim_invalid_controls_and_requests_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let fx = Fixtures::new("shimclosed");
    let valid = fx.default_request("valid");
    let malformed = fx.root.join("malformed.json");
    std::fs::write(&malformed, "{not-json").unwrap();
    let wrong_schema = fx.root.join("wrong-schema.json");
    std::fs::write(&wrong_schema, r#"{"version":2,"project_root":"/x"}"#).unwrap();
    let nonexistent_root = fx.root.join("nonexistent-root.json");
    std::fs::write(
        &nonexistent_root,
        format!(
            r#"{{"version":1,"project_root":{}}}"#,
            jstr(&fx.root.join("does-not-exist").to_string_lossy())
        ),
    )
    .unwrap();
    let nonexec = fx.file(&["nonexec-shell"], "#!/bin/sh\n");
    std::fs::set_permissions(&nonexec, std::fs::Permissions::from_mode(0o600)).unwrap();
    let sh = PathBuf::from("/bin/sh");
    let missing = fx.root.join("missing.json");
    let missing_shell = fx.root.join("missing-shell");
    let relative = PathBuf::from("relative-control");

    let cases: Vec<(&str, Option<PathBuf>, Option<PathBuf>)> = vec![
        ("missing-both", None, None),
        ("missing-shell", Some(valid.clone()), None),
        ("missing-request", None, Some(sh.clone())),
        ("relative-request", Some(relative.clone()), Some(sh.clone())),
        ("relative-shell", Some(valid.clone()), Some(relative)),
        ("nonexistent-request", Some(missing), Some(sh.clone())),
        (
            "nonexistent-shell",
            Some(valid.clone()),
            Some(missing_shell),
        ),
        ("directory-request", Some(fx.root.clone()), Some(sh.clone())),
        ("malformed-request", Some(malformed), Some(sh.clone())),
        ("wrong-schema", Some(wrong_schema), Some(sh.clone())),
        (
            "nonexistent-project",
            Some(nonexistent_root),
            Some(sh.clone()),
        ),
        ("nonexecutable-shell", Some(valid), Some(nonexec)),
    ];
    for (name, request, real_shell) in cases {
        let canary = fx.project.join(format!("canary-{}", name));
        let script = format!("printf ran > {}", canary.display());
        let mut command = Command::new(sbx_path());
        command
            .args(["-c", &script])
            .current_dir(&fx.project)
            .env_remove("SBX_REQUEST")
            .env_remove("SBX_REAL_SHELL");
        if let Some(path) = request {
            command.env("SBX_REQUEST", path);
        }
        if let Some(path) = real_shell {
            command.env("SBX_REAL_SHELL", path);
        }
        let out = command.output().unwrap();
        assert_ne!(code(&out), 0, "case {} unexpectedly succeeded", name);
        assert!(
            stderr_s(&out).contains("sbx shim"),
            "case {} diagnostic: {}",
            name,
            stderr_s(&out)
        );
        assert!(!canary.exists(), "case {} executed the real shell", name);
    }

    // An executable outside every exec-allowed root passes prevalidation but
    // must still produce the shared post-apply exec error, never a fallback.
    let denied_shell = fx.outside.join("denied-shell");
    std::fs::copy("/bin/sh", &denied_shell).unwrap();
    std::fs::set_permissions(&denied_shell, std::fs::Permissions::from_mode(0o755)).unwrap();
    let req = fx.default_request("exec-failure");
    let canary = fx.project.join("canary-exec-failure");
    let script = format!("printf ran > {}", canary.display());
    let out = shim_command(&req, &denied_shell, &["-c", &script])
        .current_dir(&fx.project)
        .output()
        .unwrap();
    assert_eq!(code(&out), 127, "stderr: {}", stderr_s(&out));
    assert!(stderr_s(&out).contains("exec"));
    assert!(!canary.exists());

    // No arguments is still an unknown native invocation, not an unsandboxed
    // interactive-shell fallback.
    let out = Command::new(sbx_path())
        .current_dir(&fx.project)
        .env_remove("SBX_REQUEST")
        .env_remove("SBX_REAL_SHELL")
        .output()
        .unwrap();
    assert_ne!(code(&out), 0);
    assert!(stderr_s(&out).contains("sbx shim"));
}

/// Explicit native dispatch has priority over inherited shim controls,
/// including the internal probe-child operation spawned by probe.
#[test]
fn explicit_subcommands_ignore_inherited_shim_controls() {
    let fx = Fixtures::new("explicitdispatch");
    let req = fx.default_request("req");
    let explicit = || {
        let mut command = Command::new(sbx_path());
        command
            .env("SBX_REQUEST", "relative/not-the-selected-request")
            .env("SBX_REAL_SHELL", "/nonexistent/not-the-real-shell");
        command
    };

    let out = explicit().arg("version").output().unwrap();
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    let version = json_stdout(&out);
    assert_eq!(version.get("name"), Some(&Value::Str("sbx".into())));
    assert_eq!(version.get("os"), Some(&Value::Str("macos".into())));
    assert!(version.get("version").and_then(Value::as_str).is_some());
    assert!(version
        .get("libsandbox_api")
        .and_then(Value::as_str)
        .is_some());

    let out = explicit()
        .args(["compose", "--request"])
        .arg(&req)
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert!(stdout_s(&out).contains("(deny default)"));

    let out = explicit()
        .args(["run", "--request"])
        .arg(&req)
        .args(["--", "/bin/echo", "explicit-ok"])
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert_eq!(stdout_s(&out), "explicit-ok\n");

    let out = explicit().args(["child", "cwd"]).output().unwrap();
    assert_eq!(code(&out), 0, "stderr: {}", stderr_s(&out));
    assert_eq!(json_stdout(&out).get("op"), Some(&Value::Str("cwd".into())));

    std::fs::create_dir_all(fx.root.join("home-real")).unwrap();
    let out = explicit()
        .args(["probe", "--request"])
        .arg(&req)
        .env("HOME", fx.root.join("home-real"))
        .env("SBX_PROBE_SCRATCH_BASE", &fx.outside)
        .output()
        .unwrap();
    assert_eq!(
        code(&out),
        0,
        "stdout: {} stderr: {}",
        stdout_s(&out),
        stderr_s(&out)
    );
}

/// Failure injection exercises the exact shim/apply/canary path without any
/// fallback. This block is absent from normal production builds.
#[cfg(feature = "test-overrides")]
#[test]
fn shim_sandbox_initialization_failure_never_runs_shell() {
    let fx = Fixtures::new("shiminitfailure");
    let req = fx.default_request("req");
    let canary = fx.project.join("canary");
    let script = format!("printf ran > {}", canary.display());
    let out = shim_command(&req, Path::new("/bin/sh"), &["-c", &script])
        .current_dir(&fx.project)
        .env("SBX_FORCE_INIT_FAILURE", "1")
        .output()
        .unwrap();
    assert_eq!(code(&out), 3);
    assert!(stderr_s(&out).contains("SBX_FORCE_INIT_FAILURE"));
    assert!(!canary.exists());
}

/// Normal debug/release binaries ignore BOTH legacy ambient overrides. The
/// byte checks make accidental inclusion of the gated branches visible too.
#[cfg(not(feature = "test-overrides"))]
#[test]
fn production_binary_ignores_legacy_environment_overrides() {
    let fx = Fixtures::new("productionoverrides");
    let req = fx.default_request("req");
    let helper = fx.install_helper();
    let legacy = [
        ("SBX_ALLOW_ALL_PROFILE", "1"),
        ("SBX_FORCE_INIT_FAILURE", "1"),
    ];

    let binary = std::fs::read(sbx_path()).unwrap();
    for name in ["SBX_ALLOW_ALL_PROFILE", "SBX_FORCE_INIT_FAILURE"] {
        assert!(
            !binary
                .windows(name.len())
                .any(|window| window == name.as_bytes()),
            "production executable still contains legacy override {}",
            name
        );
    }

    let out = run_sbx_env(&req, &["/bin/echo", "production-ok"], &legacy);
    assert_eq!(
        code(&out),
        0,
        "forced-failure override was honored: {}",
        stderr_s(&out)
    );
    assert_eq!(stdout_s(&out), "production-ok\n");

    let denied = fx.outside.join("must-stay-denied");
    let out = run_sbx_env(
        &req,
        &[
            helper.to_str().unwrap(),
            "child",
            "fs-write",
            denied.to_str().unwrap(),
        ],
        &[("SBX_ALLOW_ALL_PROFILE", "1")],
    );
    assert_eq!(
        code(&out),
        10,
        "allow-all override disabled enforcement: {}",
        stdout_s(&out)
    );
    assert!(!denied.exists());

    let out = Command::new(sbx_path())
        .args(["compose", "--request"])
        .arg(&req)
        .env("SBX_ALLOW_ALL_PROFILE", "1")
        .output()
        .unwrap();
    assert_eq!(code(&out), 0);
    assert!(stdout_s(&out).contains("(deny default)"));
}

/// The composed profile must not grant access to the real HOME.
#[test]
fn profile_never_covers_real_home() {
    let fx = Fixtures::new("realhome");
    let req = fx.default_request("req");
    let out = Command::new(sbx_path())
        .args(["compose", "--request"])
        .arg(&req)
        .output()
        .unwrap();
    let text = stdout_s(&out);
    let real_home = std::env::var("HOME").unwrap();
    let real_home = real_home.trim_end_matches('/');

    // check every quoted path in any file-write line
    for line in text.lines() {
        if !line.contains("file-write") {
            continue;
        }
        let mut rest: &str = line;
        while let Some(i) = rest.find('"') {
            let after = &rest[i + 1..];
            let Some(j) = after.find('"') else { break };
            let path = &after[..j];
            rest = &after[j + 1..];
            if path == "/dev/null" || path == "/dev/zero" || path == "/dev/tty" {
                continue;
            }
            assert!(
                path != real_home && !real_home.starts_with(&format!("{}/", path)),
                "composed profile grants file-write covering real HOME: {}",
                path
            );
        }
    }
    // the synthetic home/temp are inside the project, never the real home
    assert!(!text.contains(&format!("(subpath \"{}\")", real_home)));
}

/// Explicit deny_write blocks writes inside the otherwise writable project
/// tree while preserving reads, and an explicit read-write grant overrides it.
#[test]
fn denied_writes_inside_project_fail() {
    let fx = Fixtures::new("denywrite");
    let helper = fx.install_helper();
    let cfg = fx.file(&["project", "opencode.json"], "{}\n");
    let cfgc = fx.project.join("opencode.jsonc");
    let dot_dir = fx.project.join(".opencode");
    std::fs::create_dir_all(&dot_dir).unwrap();
    let dot_file = dot_dir.join("evil.ts");

    let req = fx.root.join("req-deny-write.json");
    let body = format!(
        r#"{{"version":1,
  "project_root":{},
  "deny_write":[
    {{"path":{},"match":"literal"}},
    {{"path":{},"match":"literal"}},
    {}
  ],
  "network":"deny"}}"#,
        jstr(&fx.project.to_string_lossy()),
        jstr(&cfg.to_string_lossy()),
        jstr(&cfgc.to_string_lossy()),
        jstr(&dot_dir.to_string_lossy()),
    );
    std::fs::write(&req, body).unwrap();

    // Reading existing protected config still works.
    let out = child_op(&req, &helper, "fs-read", &cfg);
    assert_eq!(
        code(&out),
        0,
        "expected read to succeed: {}",
        stdout_s(&out)
    );

    // Overwriting existing protected literal, creating missing protected literal,
    // and creating inside protected subpath all fail with EPERM (exit 10).
    for target in [&cfg, &cfgc, &dot_file] {
        let out = child_op(&req, &helper, "fs-write", target);
        assert_eq!(
            code(&out),
            10,
            "expected EPERM writing {:?}; got stdout={} stderr={}",
            target,
            stdout_s(&out),
            stderr_s(&out)
        );
    }
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "{}\n");
    assert!(!cfgc.exists());
    assert!(!dot_file.exists());

    // Normal sibling files inside the project remain writable.
    let ok = fx.project.join("normal.txt");
    let out = child_op(&req, &helper, "fs-write", &ok);
    assert_eq!(
        code(&out),
        0,
        "expected normal write to succeed: {}",
        stdout_s(&out)
    );

    // Explicit read-write grant overrides deny_write.
    let grant_req = fx.root.join("req-deny-write-grant.json");
    let grant_body = format!(
        r#"{{"version":1,
  "project_root":{},
  "deny_write":[{{"path":{},"match":"literal"}}],
  "grants":[{{"path":{},"mode":"read-write"}}],
  "network":"deny"}}"#,
        jstr(&fx.project.to_string_lossy()),
        jstr(&cfg.to_string_lossy()),
        jstr(&cfg.to_string_lossy()),
    );
    std::fs::write(&grant_req, grant_body).unwrap();
    let out = child_op(&grant_req, &helper, "fs-write", &cfg);
    assert_eq!(
        code(&out),
        0,
        "expected read-write grant to override deny_write: {}",
        stdout_s(&out)
    );
}

/// `deny_env_files: true` blocks `.env` and `.env.*` across root and nested
/// subdirectories while allowing `.env.example`, non-`.env` files, and explicit
/// read grants.
#[test]
fn deny_env_files_blocks_nested_and_suffixed_env_but_allows_example() {
    let fx = Fixtures::new("denyenvfiles");
    let helper = fx.install_helper();

    let root_env = fx.file(&["project", ".env"], "SECRET=root\n");
    let root_env_local = fx.file(&["project", ".env.local"], "SECRET=local\n");
    let nested_env = fx.file(&["project", "packages", "app", ".env"], "SECRET=nested\n");
    let nested_env_prod = fx.file(
        &["project", "packages", "app", ".env.production"],
        "SECRET=prod\n",
    );
    let root_example = fx.file(&["project", ".env.example"], "KEY=example\n");
    let nested_example = fx.file(
        &["project", "packages", "app", ".env.example"],
        "KEY=nested-example\n",
    );
    let env_txt = fx.file(&["project", "env.txt"], "not an env file\n");
    let my_env_txt = fx.file(&["project", "my.env.txt"], "also not an env file\n");

    let req = fx.root.join("req-deny-env.json");
    let body = format!(
        r#"{{"version":1,
  "project_root":{},
  "deny_env_files":true,
  "network":"deny"}}"#,
        jstr(&fx.project.to_string_lossy()),
    );
    std::fs::write(&req, body).unwrap();

    for denied in [&root_env, &root_env_local, &nested_env, &nested_env_prod] {
        let out = child_op(&req, &helper, "fs-read", denied);
        assert_eq!(
            code(&out),
            10,
            "expected EPERM reading {:?}; got exit {} stdout={} stderr={}",
            denied,
            code(&out),
            stdout_s(&out),
            stderr_s(&out)
        );
    }

    for allowed in [&root_example, &nested_example, &env_txt, &my_env_txt] {
        let out = child_op(&req, &helper, "fs-read", allowed);
        assert_eq!(
            code(&out),
            0,
            "expected read to succeed for {:?}; got exit {} stdout={} stderr={}",
            allowed,
            code(&out),
            stdout_s(&out),
            stderr_s(&out)
        );
    }

    // An explicit read grant on `.env.local` overrides `deny_env_files`.
    let grant_req = fx.root.join("req-deny-env-grant.json");
    let grant_body = format!(
        r#"{{"version":1,
  "project_root":{},
  "deny_env_files":true,
  "grants":[{{"path":{},"mode":"read"}}],
  "network":"deny"}}"#,
        jstr(&fx.project.to_string_lossy()),
        jstr(&root_env_local.to_string_lossy()),
    );
    std::fs::write(&grant_req, grant_body).unwrap();

    let out = child_op(&grant_req, &helper, "fs-read", &root_env_local);
    assert_eq!(
        code(&out),
        0,
        "expected explicit read grant to override deny_env_files: stdout={} stderr={}",
        stdout_s(&out),
        stderr_s(&out)
    );
    // Un-granted `.env` remains denied.
    let out = child_op(&grant_req, &helper, "fs-read", &root_env);
    assert_eq!(
        code(&out),
        10,
        "expected un-granted .env to remain denied: stdout={} stderr={}",
        stdout_s(&out),
        stderr_s(&out)
    );
}
