//! Phase 1 feasibility harness for macOS Seatbelt-based command sandboxing.
//!
//! Modules:
//! - [`json`]: dependency-free strict JSON
//! - [`request`]: request/policy schema + strict validation
//! - [`profile`]: Seatbelt profile composer (deterministic)
//! - [`envbuild`]: synthetic HOME / private temp / cache env rebuild
//! - [`sandbox`]: libsandbox FFI (isolated unsafe), modern sandbox_apply API
//! - [`ops`]: child ops runner for tests/diagnostics
//! - [`probe`]: enforcement probe (parent + sandboxed child)
//! - [`cli`]: the `sbx` helper executable

pub mod cli;
pub mod envbuild;
pub mod json;
pub mod ops;
pub mod probe;
pub mod profile;
pub mod request;
pub mod sandbox;
