//! Seatbelt application via direct FFI to libsandbox.
//!
//! IMPORTANT (macOS 26): the classic `sandbox_init`/`sandbox_free_error` API
//! no longer exists (removed from libsandbox; the SDK header marks it
//! deprecated since 10.8 and the 26.2 SDK's libsandbox.tbd no longer exports
//! it). This module uses the *modern* API that Apple's own `/usr/bin/sandbox-exec`
//! imports (confirmed by disassembly):
//!
//! ```c
//! void *sandbox_create_params(void);
//! int   sandbox_set_param(void *params, const char *key, const char *value);
//! void *sandbox_compile_string(const char *source, void *params, char **errorbuf);
//! int   sandbox_apply(void *profile);   // 0 on success
//! void  sandbox_free_params(void *params);
//! void  sandbox_free_profile(void *profile);
//! ```
//!
//! `sandbox_compile_string` returns a profile handle (0 on failure). There is
//! NO error-freeing function in the modern API (and `sandbox-exec` does not
//! free the error buffer either), so the error string is copied and the
//! original pointer is left alone.
//!
//! All FFI is isolated here. Callers must be the separate helper executable —
//! never the OpenCode/Node process (process boundary, see README).

use std::fmt;

#[derive(Debug)]
pub enum ApplyError {
    /// Profile failed to compile (bad syntax / unknown filter).
    Compile(String),
    /// `sandbox_apply` refused — notably because this process is already
    /// sandboxed (a sandboxed process cannot apply a new profile).
    ApplyFailed,
    /// Feature-gated test seam: pretend init failed without touching the
    /// kernel. Normal debug/release builds do not contain this variant.
    #[cfg(feature = "test-overrides")]
    ForcedInitFailure,
    /// Not macOS.
    UnsupportedPlatform,
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyError::Compile(msg) => write!(f, "profile compilation failed: {}", msg),
            ApplyError::ApplyFailed => write!(
                f,
                "sandbox_apply failed (is this process already sandboxed? a sandboxed \
                 process cannot apply a new profile)"
            ),
            #[cfg(feature = "test-overrides")]
            ApplyError::ForcedInitFailure => {
                write!(
                    f,
                    "sandbox initialization forced to fail (SBX_FORCE_INIT_FAILURE=1)"
                )
            }
            ApplyError::UnsupportedPlatform => write!(
                f,
                "unsupported platform: Seatbelt enforcement requires macOS"
            ),
        }
    }
}

/// Apply `profile` to the current process. On success, the sandbox is in
/// effect for this process and every process it creates hereafter; it cannot
/// be removed. On error, nothing was applied (fail closed).
#[cfg(target_os = "macos")]
pub fn apply(profile: &str) -> Result<(), ApplyError> {
    #[cfg(feature = "test-overrides")]
    if std::env::var("SBX_FORCE_INIT_FAILURE").ok().as_deref() == Some("1") {
        return Err(ApplyError::ForcedInitFailure);
    }
    // NUL can never occur: request validation rejects it and escaping
    // preserves the rest. Belt and braces anyway.
    let src = std::ffi::CString::new(profile)
        .map_err(|_| ApplyError::Compile("profile contains NUL".to_string()))?;
    unsafe {
        let params = sandbox_create_params();
        if params.is_null() {
            return Err(ApplyError::Compile(
                "sandbox_create_params failed".to_string(),
            ));
        }
        let mut errorbuf: *mut std::ffi::c_char = std::ptr::null_mut();
        let handle = sandbox_compile_string(src.as_ptr(), params, &mut errorbuf);
        if handle == 0 {
            let msg = if errorbuf.is_null() {
                "unknown compile error".to_string()
            } else {
                std::ffi::CStr::from_ptr(errorbuf)
                    .to_string_lossy()
                    .into_owned()
                // no sandbox_free_error exists in the modern API; the buffer
                // is not owned by us — intentionally not freed (sandbox-exec
                // leaks it the same way).
            };
            sandbox_free_params(params);
            return Err(ApplyError::Compile(msg));
        }
        let rc = sandbox_apply(handle);
        sandbox_free_params(params);
        sandbox_free_profile(handle);
        if rc != 0 {
            return Err(ApplyError::ApplyFailed);
        }
    }
    Ok(())
}

// Link against the SDK's libsandbox (install name /usr/lib/libsandbox.1.dylib,
// satisfied from the dyld shared cache at runtime).
#[cfg(target_os = "macos")]
#[link(name = "sandbox")]
unsafe extern "C" {
    fn sandbox_create_params() -> *mut std::ffi::c_void;

    // Part of the modern API; unused because we pass no profile params, but
    // declared for completeness/diagnostics.
    #[allow(dead_code)]
    fn sandbox_set_param(
        params: *mut std::ffi::c_void,
        key: *const std::ffi::c_char,
        value: *const std::ffi::c_char,
    ) -> std::ffi::c_int;

    fn sandbox_compile_string(
        source: *const std::ffi::c_char,
        params: *mut std::ffi::c_void,
        errorbuf: *mut *mut std::ffi::c_char,
    ) -> i64;

    fn sandbox_apply(profile: i64) -> std::ffi::c_int;

    fn sandbox_free_params(params: *mut std::ffi::c_void);

    fn sandbox_free_profile(profile: i64);
}

#[cfg(not(target_os = "macos"))]
pub fn apply(_profile: &str) -> Result<(), ApplyError> {
    Err(ApplyError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_error_message_is_actionable() {
        // On macOS this applies a trivial invalid profile and must fail with
        // a compile error (fail closed, no crash); elsewhere it must report
        // the unsupported platform. Either way: Err, never a panic.
        let err = apply("(version 1)(deny default)(definitely-not-a-filter)");
        assert!(err.is_err());
        let msg = err.unwrap_err().to_string();
        assert!(
            msg.contains("compilation failed") || msg.contains("unsupported platform"),
            "unexpected: {}",
            msg
        );
    }
}
