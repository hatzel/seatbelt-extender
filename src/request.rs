//! Request/policy JSON schema: parsing and strict validation.
//!
//! The TypeScript side (later phase) produces this document per spawn; the
//! helper composes a Seatbelt profile from it. Parsing is fail-closed: any
//! unknown field, bad type, or unsafe path is an error, and the helper never
//! executes a command unless the whole request validates.

use crate::json::Value;

#[derive(Debug, Clone, PartialEq)]
pub enum Network {
    Deny,
    Allow,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// Absolute, normalized path (no `..`/`.` components, no trailing slash).
    pub path: String,
    /// true → `(literal ...)`, false → `(subpath ...)`.
    pub literal: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub path: String,
    /// true → read+write, false → read only.
    pub read_write: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub project_root: String,
    pub workdir: Option<String>,
    pub home: Option<String>,
    pub temp_dir: Option<String>,
    pub extra_read: Vec<Rule>,
    pub extra_write: Vec<Rule>,
    pub deny_read: Vec<Rule>,
    pub deny_write: Vec<Rule>,
    pub deny_env_files: bool,
    pub grants: Vec<Grant>,
    pub network: Network,
}

impl Request {
    /// Synthetic HOME (inside the workspace by default).
    pub fn home_path(&self) -> String {
        self.home
            .clone()
            .unwrap_or_else(|| format!("{}/.sandbox-home", self.project_root))
    }

    /// Sandbox-private temp dir (inside the workspace by default).
    pub fn temp_path(&self) -> String {
        self.temp_dir
            .clone()
            .unwrap_or_else(|| format!("{}/.sandbox-tmp", self.project_root))
    }
}

const KNOWN_KEYS: &[&str] = &[
    "version",
    "project_root",
    "workdir",
    "home",
    "temp_dir",
    "extra_read",
    "extra_write",
    "deny_read",
    "deny_write",
    "deny_env_files",
    "grants",
    "network",
];

/// Read a request document from `path` (which may not exist → error).
pub fn load(path: &std::ffi::OsStr) -> Result<Request, String> {
    let text = std::fs::read_to_string(std::path::Path::new(path))
        .map_err(|e| format!("cannot read request file {:?}: {}", path, e))?;
    parse(&text)
}

/// Parse and strictly validate a request document.
pub fn parse(text: &str) -> Result<Request, String> {
    let v = Value::parse(text).map_err(|e| e.to_string())?;
    from_value(&v)
}

fn from_value(v: &Value) -> Result<Request, String> {
    let obj = match v {
        Value::Obj(_) => v,
        _ => return Err("request must be a JSON object".into()),
    };
    if let Some(keys) = unknown_keys(obj) {
        return Err(format!("unknown request field(s): {}", keys.join(", ")));
    }
    let version = obj
        .get("version")
        .ok_or("missing required field \"version\"")?
        .as_num()
        .ok_or("\"version\" must be the number 1")?;
    if version != 1.0 {
        return Err(format!(
            "unsupported request version {} (this helper speaks version 1)",
            version
        ));
    }
    let project_root = required_path(obj, "project_root")?;
    let workdir = optional_path(obj, "workdir")?;
    let home = optional_path(obj, "home")?;
    let temp_dir = optional_path(obj, "temp_dir")?;
    let extra_read = rules(obj, "extra_read")?;
    let extra_write = rules(obj, "extra_write")?;
    let deny_read = rules(obj, "deny_read")?;
    let deny_write = rules(obj, "deny_write")?;
    let deny_env_files = match obj.get("deny_env_files") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("\"deny_env_files\" must be a boolean".into()),
    };
    let grants = grants(obj, "grants")?;
    let network = match obj.get("network") {
        None => Network::Deny,
        Some(Value::Str(s)) if s == "deny" => Network::Deny,
        Some(Value::Str(s)) if s == "allow" => Network::Allow,
        Some(_) => return Err("\"network\" must be \"deny\" or \"allow\"".into()),
    };
    if home.as_deref() == Some(project_root.as_str()) {
        return Err("\"home\" must not be the project root itself".into());
    }
    if temp_dir.as_deref() == Some(project_root.as_str()) {
        return Err("\"temp_dir\" must not be the project root itself".into());
    }
    if home.is_some() && home == temp_dir {
        return Err("\"home\" and \"temp_dir\" must differ".into());
    }
    Ok(Request {
        project_root,
        workdir,
        home,
        temp_dir,
        extra_read,
        extra_write,
        deny_read,
        deny_write,
        deny_env_files,
        grants,
        network,
    })
}

fn unknown_keys(obj: &Value) -> Option<Vec<String>> {
    if let Value::Obj(pairs) = obj {
        let bad: Vec<String> = pairs
            .iter()
            .map(|(k, _)| k.clone())
            .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
            .collect();
        if bad.is_empty() {
            None
        } else {
            Some(bad)
        }
    } else {
        None
    }
}

fn required_path(obj: &Value, key: &str) -> Result<String, String> {
    let v = obj
        .get(key)
        .ok_or(format!("missing required field {:?}", key))?;
    let s = v.as_str().ok_or(format!("{:?} must be a string", key))?;
    validate_path(s).map_err(|e| format!("{:?}: {}", key, e))?;
    Ok(s.to_string())
}

fn optional_path(obj: &Value, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => {
            validate_path(s).map_err(|e| format!("{:?}: {}", key, e))?;
            Ok(Some(s.to_string()))
        }
        Some(_) => Err(format!("{:?} must be a string or null", key)),
    }
}

fn rules(obj: &Value, key: &str) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    match obj.get(key) {
        None | Some(Value::Null) => return Ok(out),
        Some(Value::Arr(items)) => {
            for item in items {
                out.push(parse_rule(item).map_err(|e| format!("{:?}: {}", key, e))?);
            }
        }
        Some(_) => return Err(format!("{:?} must be an array", key)),
    }
    Ok(out)
}

fn parse_rule(item: &Value) -> Result<Rule, String> {
    match item {
        Value::Str(s) => {
            validate_path(s).map_err(|e| format!("rule {:?}: {}", s, e))?;
            Ok(Rule {
                path: s.to_string(),
                literal: false,
            })
        }
        Value::Obj(pairs) => {
            let known: &[&str] = &["path", "match"];
            let bad: Vec<&String> = pairs
                .iter()
                .map(|(k, _)| k)
                .filter(|k| !known.contains(&&***k))
                .collect();
            if !bad.is_empty() {
                return Err(format!("rule object has unknown field(s) {:?}", bad));
            }
            let path = item
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or("rule object needs a string \"path\"")?;
            validate_path(path).map_err(|e| format!("rule {:?}: {}", path, e))?;
            let literal = match item.get("match") {
                None => false,
                Some(Value::Str(m)) if m == "subpath" => false,
                Some(Value::Str(m)) if m == "literal" => true,
                Some(_) => return Err("rule \"match\" must be \"subpath\" or \"literal\"".into()),
            };
            Ok(Rule {
                path: path.to_string(),
                literal,
            })
        }
        _ => Err("rules must be strings or {\"path\":..., \"match\":...} objects".into()),
    }
}

fn grants(obj: &Value, key: &str) -> Result<Vec<Grant>, String> {
    let mut out = Vec::new();
    match obj.get(key) {
        None | Some(Value::Null) => return Ok(out),
        Some(Value::Arr(items)) => {
            for item in items {
                let bad_keys = match item {
                    Value::Obj(pairs) => {
                        let known: &[&str] = &["path", "mode"];
                        pairs
                            .iter()
                            .map(|(k, _)| k.clone())
                            .filter(|k| !known.contains(&k.as_str()))
                            .collect::<Vec<_>>()
                    }
                    _ => {
                        return Err(format!("{:?} entries must be objects", key));
                    }
                };
                if !bad_keys.is_empty() {
                    return Err(format!(
                        "{:?}: grant object has unknown field(s) {:?}",
                        key, bad_keys
                    ));
                }
                let path = item
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or(format!("{:?}: grant needs a string \"path\"", key))?;
                validate_path(path).map_err(|e| format!("{:?}: grant {:?}: {}", key, path, e))?;
                let mode = item
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .ok_or(format!("{:?}: grant needs \"mode\"", key))?;
                let read_write = match mode {
                    "read" => false,
                    "read-write" => true,
                    _ => {
                        return Err(format!(
                            "{:?}: grant \"mode\" must be \"read\" or \"read-write\"",
                            key
                        ))
                    }
                };
                out.push(Grant {
                    path: path.to_string(),
                    read_write,
                });
            }
        }
        Some(_) => return Err(format!("{:?} must be an array", key)),
    }
    Ok(out)
}

/// Validate a path supplied in a request: absolute, lexically normalized,
/// no NUL, no trailing slash, not the filesystem root. Nonexistent paths are
/// fine (future outputs live under allowed roots); lexical `..` is rejected
/// so a request cannot smuggle traversal into the composed profile.
pub fn validate_path(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err("path is empty".into());
    }
    if !s.starts_with('/') {
        return Err(format!("path must be absolute (got {:?})", s));
    }
    if s.contains('\0') {
        return Err("path contains NUL".into());
    }
    if s == "/" || s.ends_with('/') {
        return Err(
            "path must not end with '/' and must be deeper than the filesystem root".into(),
        );
    }
    for comp in s.split('/') {
        if comp.is_empty() {
            // only the leading component may be empty
            if comp.is_empty() && s.starts_with('/') && comp.as_ptr() == s.as_ptr() {
                continue;
            }
            return Err(format!("path has an empty component ({:?})", s));
        }
        if comp == "." || comp == ".." {
            return Err(format!(
                "path must be normalized; refusing {:?} component",
                comp
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_minimal_request() {
        let r = parse(r#"{"version":1,"project_root":"/ws/proj"}"#).unwrap();
        assert_eq!(r.project_root, "/ws/proj");
        assert_eq!(r.home_path(), "/ws/proj/.sandbox-home");
        assert_eq!(r.temp_path(), "/ws/proj/.sandbox-tmp");
        assert!(!r.deny_env_files);
        assert_eq!(r.network, Network::Deny);
    }

    #[test]
    fn accepts_full_request() {
        let r = parse(
            r#"{"version":1,"project_root":"/ws/proj","workdir":"/ws/proj/sub",
                "home":"/ws/home","temp_dir":"/ws/tmp",
                "extra_read":["/opt/tooling",{"path":"/etc/hosts","match":"literal"}],
                "extra_write":["/var/log/mytool"],
                "deny_read":["/Users/u/.ssh",{"path":"/ws/proj/.env","match":"subpath"}],
                "deny_write":["/ws/proj/.opencode",{"path":"/ws/proj/opencode.json","match":"literal"}],
                "deny_env_files":true,
                "grants":[{"path":"/Users/u/zshrc","mode":"read"},{"path":"/tmp/x","mode":"read-write"}],
                "network":"allow"}"#,
        )
        .unwrap();
        assert_eq!(r.workdir.as_deref(), Some("/ws/proj/sub"));
        assert_eq!(r.extra_read.len(), 2);
        assert!(r.extra_read[1].literal);
        assert_eq!(r.deny_read.len(), 2);
        assert_eq!(r.deny_write.len(), 2);
        assert!(r.deny_write[1].literal);
        assert!(r.deny_env_files);
        assert_eq!(r.grants.len(), 2);
        assert!(r.grants[1].read_write);
        assert_eq!(r.network, Network::Allow);

        let r_false =
            parse(r#"{"version":1,"project_root":"/ws/proj","deny_env_files":false}"#).unwrap();
        assert!(!r_false.deny_env_files);
    }

    #[test]
    fn rejects_unknown_and_mistyped_fields() {
        assert!(parse(r#"{"version":1,"project_root":"/w","extra":1}"#)
            .unwrap_err()
            .contains("unknown request field"));
        assert!(parse(r#"{"version":"1","project_root":"/w"}"#).is_err());
        assert!(parse(r#"{"version":2,"project_root":"/w"}"#)
            .unwrap_err()
            .contains("version"));
        assert!(parse(r#"{"project_root":"/w"}"#).is_err());
        assert!(parse(r#"{"version":1,"project_root":5}"#).is_err());
        assert!(parse(r#"{"version":1,"project_root":"/w","network":"sometimes"}"#).is_err());
        assert!(parse(
            r#"{"version":1,"project_root":"/w","grants":[{"path":"/x","mode":"admin"}]}"#
        )
        .is_err());
        assert!(parse(
            r#"{"version":1,"project_root":"/w","deny_read":[{"path":"/x","match":"glob"}]}"#
        )
        .is_err());
        assert!(parse(
            r#"{"version":1,"project_root":"/w","deny_write":[{"path":"/x","match":"glob"}]}"#
        )
        .is_err());
        assert!(parse(r#"{"version":1,"project_root":"/w","deny_env_files":"true"}"#).is_err());
        assert!(parse(r#"{"version":1,"project_root":"/w","deny_env_files":1}"#).is_err());
        assert!(parse(r#"{"version":1,"project_root":"/w","deny_env_files":null}"#).is_err());
    }

    #[test]
    fn rejects_unsafe_paths() {
        for bad in [
            "relative/path",
            "",
            "/",
            "/a/../b",
            "/a/./b",
            "/a//b",
            "/a/b/",
            "/a\u{0}b",
        ] {
            assert!(
                parse(&format!(r#"{{"version":1,"project_root":{:?}}}"#, bad)).is_err(),
                "should reject {:?}",
                bad
            );
        }
        // ... but unusual-but-valid characters are fine
        for good in ["/a b/c", r#"/a"b\c"#, "/a;b(c)/日本", "/a\nb"] {
            assert!(
                parse(&format!(r#"{{"version":1,"project_root":{:?}}}"#, good)).is_ok(),
                "should accept {:?}",
                good
            );
        }
    }

    #[test]
    fn rejects_broken_json_and_duplicate_keys() {
        assert!(parse("{ not json").is_err());
        assert!(parse(r#"{"version":1,"project_root":"/a","project_root":"/b"}"#).is_err());
    }

    #[test]
    fn rejects_conflicting_roots() {
        assert!(parse(r#"{"version":1,"project_root":"/w","home":"/w"}"#).is_err());
        assert!(parse(r#"{"version":1,"project_root":"/w","temp_dir":"/w"}"#).is_err());
        assert!(parse(r#"{"version":1,"project_root":"/w","home":"/h","temp_dir":"/h"}"#).is_err());
    }

    #[test]
    fn malformed_json_fails_with_position() {
        let e = parse("{\"version\":1,\"project_root\":\"/a\"} junk").unwrap_err();
        assert!(e.contains("trailing"), "got: {}", e);
    }
}
