//! Seatbelt profile composer.
//!
//! Turns a validated [`Request`] into profile text. Deny-by-default; system
//! runtime reads allowed; project/workdir/synthetic-home/private-temp
//! writable; explicit deny-read rules (emitted after broad read allows so a
//! narrower deny wins, see VERIFIED.md: empirically the *last matching rule
//! wins* on this host); grants emitted last so explicit user approvals
//! override the deny-read rules.
//!
//! Composition is deterministic in production: it depends only on the
//! request. The `test-overrides` Cargo feature adds an explicit test-only
//! environment seam; normal debug and release binaries do not contain it.

use crate::request::{Network, Request, Rule};

/// Base system paths ordinary CLI programs need to read (dyld, libSystem,
/// shells, locales, timezone data, ...). `literal "/"` is required on this
/// host: dyld's cache finder stats the root directory vnode and aborts
/// (SIGABRT) if it is denied — see VERIFIED.md.
const SYSTEM_READ_SUBPATHS: &[&str] = &[
    "/usr",
    "/System",
    "/bin",
    "/sbin",
    // /etc is a symlink to /private/etc. Seatbelt checks both spellings;
    // ordinary files such as hosts and gitconfig must be reachable via /etc.
    "/etc",
    "/private/etc",
    "/Library",
    // Apple Silicon Homebrew lives outside /usr. Include both the /bin
    // symlinks and their resolved Cellar/opt targets. Intel's /usr/local
    // prefix is already covered by /usr above.
    "/opt/homebrew",
    "/dev",
    // NOTE: /var is a symlink to /private/var. Seatbelt checks BOTH the
    // provided and the resolved path on this host, so allowing "/var" does
    // NOT open /private/var/db or /private/var/folders (verified). It only
    // lets tools that use the /var spelling (xcode-select shims) resolve
    // their indirection links under /private/var/select.
    "/var",
    "/private/var/select",
    "/usr/libexec",
    "/private/var/db/timezone",
];

const SYSTEM_EXEC_SUBPATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/opt/homebrew",
    "/private/var/select",
    // Command-line toolchain shims (git, python3, ...) live here.
    "/Library/Developer/CommandLineTools",
];

/// Environment-variable overrides that create cache-like paths under the
/// synthetic home; process-exec is denied under these to block direct binary
/// planting from the sandboxed tree (design.md §7). Interpreter-mediated
/// execution is not an escalation in this threat model.
const HOME_CACHE_SUBDIRS: &[&str] = &[".cache", ".npm", "go", ".cargo/registry", ".cargo/git"];

pub fn compose(req: &Request) -> String {
    #[cfg(feature = "test-overrides")]
    {
        let enforcing = std::env::var("SBX_ALLOW_ALL_PROFILE").ok().as_deref() != Some("1");
        compose_opts(req, enforcing)
    }
    #[cfg(not(feature = "test-overrides"))]
    {
        compose_opts(req, true)
    }
}

/// Compose with an explicit enforcement switch. `enforcing == false` exists
/// solely for probe tests. Production callers use [`compose`], which always
/// enforces unless the crate was explicitly built with `test-overrides`.
pub fn compose_opts(req: &Request, enforcing: bool) -> String {
    if !enforcing {
        return "(version 1)\n; TEST ONLY: explicitly non-enforcing profile\n(allow default)\n"
            .to_string();
    }

    let home = req.home_path();
    let temp = req.temp_path();
    let workdir = req
        .workdir
        .clone()
        .unwrap_or_else(|| req.project_root.clone());

    // --- writable roots -----------------------------------------------------
    let mut write_sub: Vec<String> = Vec::new();
    let mut write_lit: Vec<String> = Vec::new();
    push_rule(
        &mut write_sub,
        &mut write_lit,
        &Rule {
            path: req.project_root.clone(),
            literal: false,
        },
    );
    if let Some(w) = &req.workdir {
        push_rule(
            &mut write_sub,
            &mut write_lit,
            &Rule {
                path: w.clone(),
                literal: false,
            },
        );
    }
    push_rule(
        &mut write_sub,
        &mut write_lit,
        &Rule {
            path: home.clone(),
            literal: false,
        },
    );
    push_rule(
        &mut write_sub,
        &mut write_lit,
        &Rule {
            path: temp.clone(),
            literal: false,
        },
    );
    for r in &req.extra_write {
        push_rule(&mut write_sub, &mut write_lit, r);
    }
    // /dev/null & friends are used by shells and tools; harmless devices.
    write_lit.push("/dev/null".into());
    write_lit.push("/dev/zero".into());
    write_lit.push("/dev/tty".into());

    // --- readable roots ------------------------------------------------------
    let mut read_sub: Vec<String> = Vec::new();
    let mut read_lit: Vec<String> = Vec::new();
    push_rule(
        &mut read_sub,
        &mut read_lit,
        &Rule {
            path: req.project_root.clone(),
            literal: false,
        },
    );
    if let Some(w) = &req.workdir {
        push_rule(
            &mut read_sub,
            &mut read_lit,
            &Rule {
                path: w.clone(),
                literal: false,
            },
        );
    }
    push_rule(
        &mut read_sub,
        &mut read_lit,
        &Rule {
            path: home.clone(),
            literal: false,
        },
    );
    push_rule(
        &mut read_sub,
        &mut read_lit,
        &Rule {
            path: temp.clone(),
            literal: false,
        },
    );
    for r in &req.extra_read {
        push_rule(&mut read_sub, &mut read_lit, r);
    }

    // --- deny-read (credential-like) ----------------------------------------
    let mut deny_sub: Vec<String> = Vec::new();
    let mut deny_lit: Vec<String> = Vec::new();
    for r in &req.deny_read {
        push_rule(&mut deny_sub, &mut deny_lit, r);
    }
    let mut env_roots: Vec<String> = Vec::new();
    if req.deny_env_files {
        env_roots.push(req.project_root.clone());
        if let Some(w) = &req.workdir {
            if w != &req.project_root {
                env_roots.push(w.clone());
            }
        }
        env_roots.sort();
        env_roots.dedup();
    }

    // --- deny-write (protected project files such as opencode config) -------
    let mut deny_write_sub: Vec<String> = Vec::new();
    let mut deny_write_lit: Vec<String> = Vec::new();
    for r in &req.deny_write {
        push_rule(&mut deny_write_sub, &mut deny_write_lit, r);
    }

    // --- grants (emitted last: last-match-wins, so grants override denies) ---
    let mut grant_read_sub: Vec<String> = Vec::new();
    let mut grant_read_lit: Vec<String> = Vec::new();
    let mut grant_write_sub: Vec<String> = Vec::new();
    let mut grant_write_lit: Vec<String> = Vec::new();
    for g in &req.grants {
        let rule = Rule {
            path: g.path.clone(),
            literal: false,
        };
        push_rule(&mut grant_read_sub, &mut grant_read_lit, &rule);
        if g.read_write {
            push_rule(&mut grant_write_sub, &mut grant_write_lit, &rule);
        }
    }

    // --- metadata ancestors (getcwd/path resolution support) ------------------
    // getcwd(2) walks every ancestor directory; grant file-read-metadata on
    // the *literal* ancestor chains of the workspace-adjacent roots. Homebrew's
    // Node also canonicalizes the /opt parent before reaching /opt/homebrew.
    let mut meta_lit: Vec<String> = vec!["/opt".into()];
    for root in [&req.project_root, &workdir, &home, &temp] {
        for a in ancestor_chain(root) {
            meta_lit.push(a);
        }
    }
    for rules in [&req.extra_read, &req.extra_write] {
        for r in rules {
            for a in ancestor_chain(&r.path) {
                meta_lit.push(a);
            }
        }
    }
    for g in &req.grants {
        for a in ancestor_chain(&g.path) {
            meta_lit.push(a);
        }
    }
    meta_lit.sort();
    meta_lit.dedup();

    // --- exec containment under temp/cache ------------------------------------
    let mut exec_deny_sub: Vec<String> = vec![temp.clone()];
    for c in HOME_CACHE_SUBDIRS {
        exec_deny_sub.push(format!("{}/{}", home, c));
    }
    exec_deny_sub.sort();
    exec_deny_sub.dedup();

    let mut out = String::new();
    out.push_str("(version 1)\n");
    out.push_str("; composed per-spawn by sbx (seatbelt-extender). Deny-by-default.\n");
    out.push_str("; Rule evaluation on this host: LAST matching rule wins; emits in\n");
    out.push_str(
        "; that order: baseline -> writes -> reads -> deny-read -> deny-write -> exec-deny -> grants.\n",
    );
    out.push_str("(deny default)\n\n");

    out.push_str("; --- system/runtime baseline -------------------------------------\n");
    out.push_str(&format!(
        "(allow file-read* (literal \"/\"){})\n",
        joined(
            "(subpath ",
            ")",
            &SYSTEM_READ_SUBPATHS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        )
    ));
    if !meta_lit.is_empty() {
        out.push_str("; getcwd(2) walks ancestors; metadata (stat) only, never data or listings\n");
        out.push_str(&format!(
            "(allow file-read-metadata {})\n",
            joined("(literal ", ")", &meta_lit)
        ));
    }
    out.push_str(&format!(
        "(allow process-exec* {} (subpath \"{}\"))\n",
        SYSTEM_EXEC_SUBPATHS
            .iter()
            .map(|p| format!("(subpath \"{}\")", esc(p)))
            .collect::<String>(),
        esc(&req.project_root),
    ));
    if let Some(w) = &req.workdir {
        out.push_str(&format!("(allow process-exec* (subpath \"{}\"))\n", esc(w)));
    }
    out.push_str("(allow process-fork)\n");
    out.push_str("(allow mach-lookup)\n");
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow system-socket)\n");
    out.push_str("(allow ipc-posix-shm)\n");
    out.push_str("(allow ipc-posix-sem)\n");
    out.push_str("(allow process-info*)\n");
    match req.network {
        Network::Deny => {
            out.push_str("; network: denied via (deny default); no allow rule emitted\n");
        }
        Network::Allow => {
            out.push_str("(allow network*)\n");
        }
    }
    out.push('\n');

    out.push_str("; --- writable paths ------------------------------------------------\n");
    if !write_sub.is_empty() || !write_lit.is_empty() {
        out.push_str(&allow_file_write(&write_sub, &write_lit));
    }
    out.push('\n');

    out.push_str("; --- readable paths ------------------------------------------------\n");
    if !read_sub.is_empty() || !read_lit.is_empty() {
        out.push_str(&allow_file_read(&read_sub, &read_lit));
    }
    out.push('\n');

    if !deny_sub.is_empty() || !deny_lit.is_empty() || !env_roots.is_empty() {
        out.push_str("; --- explicit deny-read (after broad allows so these win) ----------\n");
        for root in &env_roots {
            let re_root = regex_esc(root);
            out.push_str(&format!(
                "(deny file-read* (regex #\"^{}/(.*/)?\\.env(\\..+)?$\"))\n",
                re_root
            ));
            out.push_str(&format!(
                "(allow file-read* (regex #\"^{}/(.*/)?\\.env\\.example$\"))\n",
                re_root
            ));
        }
        if !deny_sub.is_empty() || !deny_lit.is_empty() {
            out.push_str(&deny_file_read(&deny_sub, &deny_lit));
        }
        out.push('\n');
    }

    if !deny_write_sub.is_empty() || !deny_write_lit.is_empty() {
        out.push_str("; --- explicit deny-write (after broad allows so these win) ---------\n");
        out.push_str(&deny_file_write(&deny_write_sub, &deny_write_lit));
        out.push('\n');
    }

    out.push_str("; --- exec containment under temp/cache paths -----------------------\n");
    out.push_str(&format!(
        "(deny process-exec* {})\n",
        joined("(subpath ", ")", &exec_deny_sub)
    ));
    out.push('\n');

    if !grant_read_sub.is_empty() || !grant_read_lit.is_empty() {
        out.push_str("; --- grants: emitted last so explicit approvals override denies ----\n");
        out.push_str(&allow_file_read(&grant_read_sub, &grant_read_lit));
        if !grant_write_sub.is_empty() || !grant_write_lit.is_empty() {
            out.push_str(&allow_file_write(&grant_write_sub, &grant_write_lit));
        }
        out.push('\n');
    }

    out
}

fn push_rule(sub: &mut Vec<String>, lit: &mut Vec<String>, r: &Rule) {
    if r.literal {
        lit.push(r.path.clone());
    } else {
        sub.push(r.path.clone());
    }
}

/// Sorted, deduplicated helper: `joined("(subpath ", ")", &v)` →
/// `(subpath "a")(subpath "b")` with each path Seatbelt-escaped.
fn joined(open: &str, close: &str, items: &[String]) -> String {
    let mut v: Vec<&String> = items.iter().collect();
    v.sort();
    v.dedup();
    v.iter()
        .map(|p| format!("{}\"{}\"{}", open, esc(p), close))
        .collect()
}

fn allow_file_read(sub: &[String], lit: &[String]) -> String {
    format!(
        "(allow file-read* {}{})\n",
        joined("(literal ", ")", lit),
        joined("(subpath ", ")", sub),
    )
}

fn allow_file_write(sub: &[String], lit: &[String]) -> String {
    format!(
        "(allow file-write* {}{})\n",
        joined("(literal ", ")", lit),
        joined("(subpath ", ")", sub),
    )
}

fn deny_file_read(sub: &[String], lit: &[String]) -> String {
    format!(
        "(deny file-read* {}{})\n",
        joined("(literal ", ")", lit),
        joined("(subpath ", ")", sub),
    )
}

fn deny_file_write(sub: &[String], lit: &[String]) -> String {
    format!(
        "(deny file-write* {}{})\n",
        joined("(literal ", ")", lit),
        joined("(subpath ", ")", sub),
    )
}

/// Literal ancestor chain of a normalized absolute path, root excluded:
/// `/a/b/c` → ["/a", "/a/b", "/a/b/c"].
pub fn ancestor_chain(p: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = p.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'/' && i > 0 {
            out.push(p[..i].to_string());
        }
    }
    out.push(p.to_string());
    out
}

/// Escape a path for use inside a Seatbelt profile string literal.
///
/// Verified on this host (see VERIFIED.md): the SBPL string lexer accepts
/// `\"`, `\\`, `\n`, `\t`, and `\xNN` escapes, and passes raw UTF-8 through.
/// We escape quotes/backslashes/whitespace-y controls and use `\xNN` for
/// other control characters; NUL never reaches here (rejected at validation).
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// Escape a path for use inside a Seatbelt `#"..."` POSIX ERE regex literal.
///
/// Verified empirically on this macOS host with `sandbox-exec`: SBPL `#"..."`
/// is a raw regex literal (the Scheme lexer does NOT unescape `\\` and
/// terminates the literal at the first `"` even when preceded by `\`).
/// Therefore POSIX ERE metacharacters are escaped with a single `\`, while `"`
/// and control characters use `\xNN` hex escapes so they cannot break out of
/// the literal.
pub fn regex_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '|' => {
                out.push('\\');
                out.push(c);
            }
            '"' => out.push_str("\\x22"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::parse;

    fn req(json: &str) -> Request {
        parse(json).unwrap()
    }

    const MINIMAL: &str = r#"{"version":1,"project_root":"/ws/proj"}"#;

    #[test]
    fn deterministic_for_identical_requests() {
        let a = compose_opts(&req(MINIMAL), true);
        let b = compose_opts(&req(MINIMAL), true);
        assert_eq!(a, b);
    }

    #[test]
    fn order_insensitive_inputs_compose_identically() {
        let a = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/proj","deny_read":["/s1","/s2"],"grants":[{"path":"/g","mode":"read"}]}"#,
            ),
            true,
        );
        let b = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/proj","deny_read":["/s2","/s1"],"grants":[{"path":"/g","mode":"read"}]}"#,
            ),
            true,
        );
        assert_eq!(a, b);
    }

    #[test]
    fn section_order_deny_before_grants() {
        let text = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/proj","deny_read":["/secret"],"grants":[{"path":"/secret","mode":"read"}]}"#,
            ),
            true,
        );
        let deny = text.find("(deny file-read*").unwrap();
        let grant = text.find("(allow file-read*").unwrap();
        // there are several allow file-read lines; the grant section header is last
        assert!(text.rfind("(allow file-read*").unwrap() > deny);
        assert!(text.contains("grants: emitted last"));
        let _ = grant;
    }

    #[test]
    fn section_order_deny_write_after_broad_write_and_before_grants() {
        let text = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/proj","deny_write":[{"path":"/ws/proj/opencode.json","match":"literal"},"/ws/proj/.opencode"],"grants":[{"path":"/ws/proj/opencode.json","mode":"read-write"}]}"#,
            ),
            true,
        );
        let broad_write = text.find("(allow file-write*").unwrap();
        let deny_write = text.find("(deny file-write*").unwrap();
        let grant_write = text.rfind("(allow file-write*").unwrap();
        assert!(broad_write < deny_write);
        assert!(deny_write < grant_write);
        assert!(text.contains("(literal \"/ws/proj/opencode.json\")"));
        assert!(text.contains("(subpath \"/ws/proj/.opencode\")"));
    }

    #[test]
    fn deny_read_emitted_after_broad_read_allow() {
        let text = compose_opts(&req(MINIMAL), true);
        let broad = text.find("(allow file-read*").unwrap();
        // deny section only present when deny_read rules exist; with none,
        // verify baseline still precedes everything user-specific
        assert!(broad > text.find("(deny default)").unwrap());
    }

    #[test]
    fn apple_silicon_homebrew_is_read_only_runtime_baseline() {
        let text = compose_opts(&req(MINIMAL), true);
        let read = text
            .lines()
            .find(|line| line.starts_with("(allow file-read* (literal \"/\")"))
            .unwrap();
        let exec = text
            .lines()
            .find(|line| line.starts_with("(allow process-exec*"))
            .unwrap();
        let metadata = text
            .lines()
            .find(|line| line.starts_with("(allow file-read-metadata"))
            .unwrap();
        assert!(read.contains("(subpath \"/opt/homebrew\")"));
        assert!(exec.contains("(subpath \"/opt/homebrew\")"));
        assert!(metadata.contains("(literal \"/opt\")"));
        assert!(!text.lines().any(|line| {
            line.contains("file-write*") && line.contains("(subpath \"/opt/homebrew\")")
        }));
    }

    #[test]
    fn exec_deny_after_exec_allow() {
        let text = compose_opts(&req(MINIMAL), true);
        assert!(
            text.rfind("(allow process-exec*").unwrap() < text.find("(deny process-exec*").unwrap()
        );
        // temp dir denied for exec, derived from default
        let deny = &text[text.find("(deny process-exec*").unwrap()..];
        assert!(deny.contains("(subpath \"/ws/proj/.sandbox-tmp\")"));
        assert!(text.contains("/ws/proj/.sandbox-home/.cache"));
    }

    #[test]
    fn network_allow_vs_deny() {
        assert!(!compose_opts(&req(MINIMAL), true).contains("(allow network*)"));
        assert!(compose_opts(
            &req(r#"{"version":1,"project_root":"/w","network":"allow"}"#),
            true
        )
        .contains("(allow network*)"));
    }

    #[test]
    fn escaping() {
        assert_eq!(esc("plain/path"), "plain/path");
        assert_eq!(esc("a\"b"), "a\\\"b");
        assert_eq!(esc("a\\b"), "a\\\\b");
        assert_eq!(esc("a\nb"), "a\\nb");
        assert_eq!(esc("a\tb"), "a\\tb");
        assert_eq!(esc("a\u{1}b"), "a\\x01b");
        assert_eq!(esc("café-日本"), "café-日本");
    }

    #[test]
    fn ancestor_chain_shape() {
        assert_eq!(ancestor_chain("/a"), vec!["/a"]);
        assert_eq!(ancestor_chain("/a/b/c"), vec!["/a", "/a/b", "/a/b/c"]);
    }

    #[test]
    fn test_seam_disables_enforcement() {
        let t = compose_opts(&req(MINIMAL), false);
        assert!(t.contains("allow default"));
        assert!(!t.contains("(deny default)"));
    }

    #[test]
    fn real_home_never_appears_in_profile() {
        // nothing derived from the environment leaks into the profile text
        let text = compose_opts(&req(MINIMAL), true);
        assert!(!text.contains(&std::env::var("HOME").unwrap_or_default()));
    }

    #[test]
    fn deny_env_files_ordering_and_grants() {
        // Disabled by default: no .env regex rules emitted.
        let default_text = compose_opts(&req(MINIMAL), true);
        assert!(!default_text.contains(r#"\.env"#));

        let text = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/proj","deny_env_files":true,"grants":[{"path":"/ws/proj/.env.local","mode":"read"}]}"#,
            ),
            true,
        );
        let broad_read = text.find("; --- readable paths").unwrap();
        let env_deny = text
            .find(r#"(deny file-read* (regex #"^/ws/proj/(.*/)?\.env(\..+)?$"))"#)
            .unwrap();
        let env_example_allow = text
            .find(r#"(allow file-read* (regex #"^/ws/proj/(.*/)?\.env\.example$"))"#)
            .unwrap();
        let grants_header = text.find("grants: emitted last").unwrap();
        let grant_read = text.rfind("(allow file-read*").unwrap();

        assert!(broad_read < env_deny);
        assert!(env_deny < env_example_allow);
        assert!(env_example_allow < grants_header);
        assert!(grants_header < grant_read);
    }

    #[test]
    fn deny_env_files_includes_distinct_workdir_and_escapes_regex_meta() {
        let text = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/my.proj+v1(a)","workdir":"/ws/work[2]","deny_env_files":true}"#,
            ),
            true,
        );
        assert!(text.contains(
            r#"(deny file-read* (regex #"^/ws/my\.proj\+v1\(a\)/(.*/)?\.env(\..+)?$"))"#
        ));
        assert!(text.contains(
            r#"(allow file-read* (regex #"^/ws/my\.proj\+v1\(a\)/(.*/)?\.env\.example$"))"#
        ));
        assert!(text.contains(r#"(deny file-read* (regex #"^/ws/work\[2\]/(.*/)?\.env(\..+)?$"))"#));
        assert!(
            text.contains(r#"(allow file-read* (regex #"^/ws/work\[2\]/(.*/)?\.env\.example$"))"#)
        );

        // Identical workdir does not duplicate regex rules.
        let same = compose_opts(
            &req(
                r#"{"version":1,"project_root":"/ws/proj","workdir":"/ws/proj","deny_env_files":true}"#,
            ),
            true,
        );
        assert_eq!(
            same.matches(r#"(deny file-read* (regex #"^/ws/proj/(.*/)?\.env(\..+)?$"))"#)
                .count(),
            1
        );
    }

    #[test]
    fn regex_escaping_handles_metachars_and_quotes() {
        assert_eq!(
            regex_esc(r#"/a.b+c*d?e^f$g(h)[i]{j}|k\l"m"#),
            r#"/a\.b\+c\*d\?e\^f\$g\(h\)\[i\]\{j\}\|k\\l\x22m"#
        );
        assert_eq!(regex_esc("/a\nb\tc"), r#"/a\x0ab\x09c"#);
    }
}
