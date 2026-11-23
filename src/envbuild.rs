//! Child environment construction.
//!
//! The child environment is rebuilt around the synthetic home and private
//! temp dir. Inheritance is allow-list based: everything not listed is
//! dropped (including DYLD_*/LD_* loader variables and SSH_AUTH_SOCK, which
//! are credential/code channels), then the documented overrides are applied.

use crate::request::Request;

/// Variables passed through from the parent, unchanged. Deliberately small.
/// No `SBX_*` name is allowlisted: shim controls, probe controls, and future
/// control variables are all excluded by construction, not by a denylist.
pub const PASSTHROUGH: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TERM",
    "USER",
    "LOGNAME",
    "SHELL",
];

/// Returns the full child environment: filtered parent variables plus the
/// rebuilt home/cache/temp variables. Deterministic given the request.
pub fn build(req: &Request) -> Vec<(String, String)> {
    let home = req.home_path();
    let temp = req.temp_path();

    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in std::env::vars() {
        if PASSTHROUGH.contains(&k.as_str()) && !out.iter().any(|(ek, _)| ek == &k) {
            out.push((k, v));
        }
    }

    let overrides: Vec<(&str, String)> = vec![
        ("HOME", home.clone()),
        ("TMPDIR", format!("{}/", temp)), // macOS convention: trailing slash
        ("TEMP", temp.clone()),
        ("TMP", temp.clone()),
        ("XDG_CACHE_HOME", format!("{}/.cache", home)),
        ("XDG_CONFIG_HOME", format!("{}/.config", home)),
        ("XDG_DATA_HOME", format!("{}/.local/share", home)),
        ("XDG_STATE_HOME", format!("{}/.local/state", home)),
        ("PIP_CACHE_DIR", format!("{}/.cache/pip", home)),
        ("CARGO_HOME", format!("{}/.cargo", home)),
        ("GOCACHE", format!("{}/.cache/go-build", home)),
        ("GOMODCACHE", format!("{}/go/pkg/mod", home)),
        ("GOPATH", format!("{}/go", home)),
        ("HF_HOME", format!("{}/.cache/huggingface", home)),
        ("npm_config_cache", format!("{}/.npm", home)),
        ("NPM_CONFIG_CACHE", format!("{}/.npm", home)),
    ];
    for (k, v) in overrides {
        out.retain(|(ek, _)| ek != k);
        out.push((k.to_string(), v));
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::parse;

    const REQ: &str = r#"{"version":1,"project_root":"/ws/proj","home":"/ws/proj/.sandbox-home","temp_dir":"/ws/proj/.sandbox-tmp"}"#;

    #[test]
    fn rebuilds_home_and_caches() {
        let env = build(&parse(REQ).unwrap());
        let get = |k: &str| env.iter().find(|(ek, _)| ek == k).map(|(_, v)| v.clone());
        assert_eq!(get("HOME").unwrap(), "/ws/proj/.sandbox-home");
        assert_eq!(get("TMPDIR").unwrap(), "/ws/proj/.sandbox-tmp/");
        assert_eq!(get("TEMP").unwrap(), "/ws/proj/.sandbox-tmp");
        assert_eq!(
            get("XDG_CACHE_HOME").unwrap(),
            "/ws/proj/.sandbox-home/.cache"
        );
        assert_eq!(
            get("XDG_CONFIG_HOME").unwrap(),
            "/ws/proj/.sandbox-home/.config"
        );
        assert_eq!(
            get("PIP_CACHE_DIR").unwrap(),
            "/ws/proj/.sandbox-home/.cache/pip"
        );
        assert_eq!(get("CARGO_HOME").unwrap(), "/ws/proj/.sandbox-home/.cargo");
        assert_eq!(
            get("GOMODCACHE").unwrap(),
            "/ws/proj/.sandbox-home/go/pkg/mod"
        );
        assert_eq!(get("GOPATH").unwrap(), "/ws/proj/.sandbox-home/go");
        assert_eq!(
            get("HF_HOME").unwrap(),
            "/ws/proj/.sandbox-home/.cache/huggingface"
        );
        assert_eq!(
            get("npm_config_cache").unwrap(),
            "/ws/proj/.sandbox-home/.npm"
        );
    }

    #[test]
    fn drops_non_allowlisted_variables() {
        let env = build(&parse(REQ).unwrap());
        assert!(env.iter().all(|(k, _)| !k.starts_with("SBX_")));
        assert!(env.iter().all(|(k, _)| PASSTHROUGH.contains(&k.as_str())
            || matches!(
                k.as_str(),
                "HOME"
                    | "TMPDIR"
                    | "TEMP"
                    | "TMP"
                    | "XDG_CACHE_HOME"
                    | "XDG_CONFIG_HOME"
                    | "XDG_DATA_HOME"
                    | "XDG_STATE_HOME"
                    | "PIP_CACHE_DIR"
                    | "CARGO_HOME"
                    | "GOCACHE"
                    | "GOMODCACHE"
                    | "GOPATH"
                    | "HF_HOME"
                    | "npm_config_cache"
                    | "NPM_CONFIG_CACHE"
            )));
    }

    #[test]
    fn deterministic() {
        assert_eq!(build(&parse(REQ).unwrap()), build(&parse(REQ).unwrap()));
    }
}
