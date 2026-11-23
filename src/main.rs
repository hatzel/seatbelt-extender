//! Entry point of the `sbx` helper. Everything happens in this separate
//! executable — `sandbox_apply` must never run in the OpenCode/Node process.

use std::ffi::OsString;

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = seatbelt_extender::cli::main_cli(args);
    std::process::exit(code);
}
