<div align="center">
  <img src="assets/logo.svg" alt="seatbelt-extender logo" width="180" />
  <h1>seatbelt-extender</h1>
  <p><strong>Native macOS Seatbelt harness and shell launcher</strong></p>
</div>

A small, dependency-free Rust crate that implements and empirically verifies
macOS **Seatbelt** sandboxing for per-project command confinement, the
enforcement spine in `design.md`. It is a **helper executable + library**: the
helper applies a composed profile in *its own process* and then `exec`s the
requested command, so every descendant inherits the sandbox. It supports both
an explicit request/argv CLI and the shell-replacement interface used by the
OpenCode V2 plugin in `plugin/`.

> **Security warning:** Running LLM-generated code means executing untrusted
> code on your machine. If you run it manually outside the sandbox, these
> protections do not apply. This is **best-effort sandboxing**, not a hardened
> security boundary. Configuration mistakes and uncovered execution paths can
> easily let a model escape the intended containment. If you need true safety
> for an untrusted model or repository, **use a disposable VM** rather than
> relying on this harness alone. See [Special risks](#special-risks).

The currently implemented integration contains **shell commands only**. See
`plugin/README.md` for its trust configuration and the unguarded surfaces.

See `VERIFIED.md` for what was actually proven on this host (macOS 26.2,
arm64), including semantic surprises.

## Why a separate executable

`sandbox_apply` must never run in the OpenCode/Node process. On macOS a
profile, once applied, is immutable and inherited by all children — so the
helper applies the profile **before** `exec`-ing the real command (argv passed
verbatim, never through a shell). There is **no unsandboxed fallback**: if the
profile cannot be validated, composed, or applied, the helper exits nonzero
and nothing runs.

## Build / test / run

```sh
# this host has rustup at ~/.rustup without PATH shims; adjust as needed
export PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$PATH"
export CARGO_HOME="$PWD/target/cargo-home"   # keep cargo state workspace-local

cargo build
cargo test                                    # 26 unit + 20 real-kernel tests
cargo test --features test-overrides          # full failure-injection suite
cargo build --release
cargo test --release --test kernel production_binary_ignores_legacy_environment_overrides
./target/release/sbx version

npm --prefix plugin run check
npm --prefix plugin run smoke:opencode:native
npm --prefix plugin run smoke:opencode:managed
```

`test-overrides` is opt-in **only for tests**. It temporarily re-enables the
legacy `SBX_ALLOW_ALL_PROFILE=1` / `SBX_FORCE_INIT_FAILURE=1` injection seams
so the probe and fail-closed paths can be tested. Normal debug and release
builds compile neither ambient override; the production test checks actual
denial/success behavior and verifies that neither legacy variable name occurs
in the executable. Never distribute a binary built with `test-overrides`.

Quality gates (available and run on this host):

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```

The test suites run:
- unit tests inline in `src/` (JSON, validation, real compile failure,
  composer determinism and ordering, escaping, env rebuild, fail-closed
  behavior);
- `tests/kernel.rs`, real `#[cfg(target_os = "macos")]` kernel tests that
  spawn the helper against synthetic fixtures under `target/itest/` (fake
  secrets only, loopback-only networking, bounded waits, cleanup), including
  native shell-shim argv, policy, dispatch, and failure tests;
- with `test-overrides`, forced apply failure in both `run` and shim modes and
  a deliberately non-enforcing profile that the real probe must reject. The
  latter uses a fake HOME under `target/`; no permissive probe writes to the
  user's HOME.

On non-macOS the kernel integration file compiles to nothing; applying a
profile still returns an unsupported-platform error.

## Managed installation

From an ordinary macOS Terminal (not a Seatbelted agent shell), run:

```sh
./scripts/install-managed-config.sh --dry-run  # preview paths/config only
./scripts/install-managed-config.sh            # build + install; uses sudo
```

The installer stages the native helper and plugin as root-owned files outside
every project at `/usr/local/lib/seatbelt-extender/`, then renders and installs
`/Library/Application Support/opencode/opencode.jsonc`. It refuses to overwrite
any existing managed `opencode.json(c)` or prior installation. Per-user state
uses `{env:HOME}/.local/state/seatbelt-extender`, expanded by OpenCode. The
script does not install an npm package globally, modify the shared OpenCode
service, or reload it explicitly; use OpenCode's normal `/reload` behavior.

For a custom-tap Homebrew alternative (without waiting for homebrew-core), see
`packaging/homebrew/README.md`. Homebrew installs only the runtime; applying
managed OpenCode configuration remains a separate explicit action. Choose one
runtime installation route rather than mixing Homebrew and system paths.

## JSON request/policy schema

Produced by the TypeScript plugin per spawn (or supplied directly). Strict validation:
unknown fields, bad types, unsafe paths, or malformed JSON are errors, and the
command never runs.

```jsonc
{
  "version": 1,                          // required, must be 1
  "project_root": "/abs/path/to/project",// required; must exist at run time
  "workdir": "/abs/path/to/worktree",    // optional second root / cwd
  "home": "/abs/synthetic-home",         // optional; default <root>/.sandbox-home
  "temp_dir": "/abs/private-tmp",        // optional; default <root>/.sandbox-tmp
  "extra_read":  ["/opt/tooling",        // string ⇒ subpath rule
                  {"path": "/etc/hosts", "match": "literal"}],
  "extra_write": ["/var/log/mytool"],
  "deny_read":   ["/Users/u/.ssh", {"path": "/w/proj/.env", "match": "subpath"}],
  "deny_write":  [{"path": "/w/proj/opencode.json", "match": "literal"}, "/w/proj/.opencode"],
  "grants":      [{"path": "/Users/u/.zshrc", "mode": "read"},     // current
                  {"path": "/tmp/build", "mode": "read-write"}],   // per-spawn
  "network": "deny"                      // "deny" (default) | "allow"
}
```

Validation rules: every path must be absolute, lexically normalized (no `.`,
`..`, empty components, trailing slash, or NUL), and deeper than `/`.
Nonexistent output/grant paths are fine — Seatbelt gates by resolved path at
syscall time, so future outputs under allowed roots work. `project_root` and a
provided `workdir` must exist as directories at execution time. `home`/
`temp_dir` must differ and must not be the project root itself. The composer is deterministic: it depends
only on the request in production (plus the explicitly enabled test feature),
never on cwd or inherited environment.

### CLI

```
sbx run --request <path> -- <argv0> [args...]   # apply profile, exec argv
sbx compose --request <path>                    # print composed profile (diff/diagnose)
sbx probe --request <path>                      # enforcement probe (see below)
sbx version                                      # JSON identity/capability

# Shell replacement (used by OpenCode); both environment controls are required:
SBX_REQUEST=/absolute/request.json \
SBX_REAL_SHELL=/bin/sh \
  sbx -c <command>
```

`run` passes everything after `--` to `exec(2)` **verbatim** (spaces, quotes,
metacharacters preserved; no shell, no command rewriting). Its cwd remains the
request's `workdir`, or `project_root` when no workdir is given.

For any argv that is not an explicit subcommand, shell-shim mode requires both
absolute controls. `SBX_REQUEST` must identify a readable, valid v1 request;
`SBX_REAL_SHELL` must be an existing executable regular file. After validation
(and only after the profile is applied), the helper preserves the process cwd
and execs exactly:

```
[SBX_REAL_SHELL, ...original argv after sbx argv0]
```

The real shell therefore receives `SBX_REAL_SHELL` as argv0. The helper does
not insert `--`, parse or join command text, add shell flags, or normalize any
argument. `-ec`, `-c command name args...`, script-file argv, and non-UTF-8
Unix arguments follow the same path. Missing/partial/relative controls,
missing/malformed requests, unusable shells, and unknown invocations without
valid controls fail closed with diagnostics. Explicit `run`, `compose`,
`probe`, `probe-child`, `child`, and `version` dispatch takes priority and
ignores inherited shim controls.

For mandatory managed-shell deployment, set OpenCode's trusted `shell` to the
same absolute `sbx` path and configure the plugin's `realShell` option (for
example `/bin/sh`). The plugin then accepts only `sbx` as the incoming shell and
arms the configured real shell per spawn. If its incoming shell was replaced,
or the plugin is unavailable and no request is supplied, execution fails
closed. See `plugin/examples/managed-opencode.jsonc` and `plugin/README.md`; that
example is illustrative only and is never installed or applied by these tests.

Exit codes: child's status (128+signal for signals); `2` = usage/control/policy
error (nothing ran); `3` = sandbox initialization failure (nothing ran); `127`
= exec failure after applying the sandbox. `probe` success is the only
successful-enforcement signal; failed probe reports go to stderr.
`probe-child` and `child` are internal subcommands (`sbx child fs-read|
fs-write|net-connect|env-get|cwd <target>` prints a JSON result and encodes
EPERM-denial as exit code 10, other errors 20).

## Profile composition

Deny-by-default; emitted rule order matters because, **verified on this
host, the last matching rule wins** (even across different specificities):

1. `(deny default)`.
2. System/runtime baseline: `file-read*` on `literal "/"` (required — dyld
   aborts with SIGABRT otherwise), `/usr /System /bin /sbin /etc /private/etc
   /Library /opt/homebrew /dev /var /private/var/select /usr/libexec
   /private/var/db/timezone`; `process-exec*` on those plus the project and
   CLT; `process-fork`, `mach-lookup`, `sysctl-read`, `system-socket`,
   `ipc-posix-shm/-sem`, `process-info*`; `file-write*` on `/dev/null`,
   `/dev/zero`, `/dev/tty`. Network: nothing (denied) or `(allow network*)`.
3. `file-read-metadata` on `/opt` (Homebrew parent traversal) and the
   **literal ancestor chains** of project/workdir/home/temp (and extra/grant
   paths) — needed because `getcwd(2)` walks every ancestor directory and some
   runtimes canonicalize parent directories. Metadata (stat) only, never data
   or listings.
4. Writes: project, workdir, synthetic home, private temp, `extra_write`.
5. Broad reads: same roots plus `extra_read`.
6. **`deny_read` and `deny_write` rules** — emitted *after* the broad allows,
   so narrower denies win inside an otherwise readable/writable tree (e.g.,
   credential files for reads, repo-level `opencode.json(c)`/`.opencode` for
   writes).
7. Exec containment: `(deny process-exec*)` under the private temp and the
   synthetic home's cache-ish subdirs (`.cache .npm go
   .cargo/registry .cargo/git`) — blocks direct binary planting; design.md
   accepts that interpreter-mediated execution is not an escalation.
8. **Grants last** — explicit per-spawn approvals therefore override the
   deny-read rules (and everything else at equal specificity). Revocation is
   simply omitting the grant at the next spawn; the grants *table itself*
   lives on the TypeScript side, not here.

The real/inherited HOME is never in the readable/writable roots, so it is
denied by default; both execution modes additionally refuse (exit 2) any
writable root that *is* or *contains* the real HOME. The child environment is rebuilt around the
synthetic home (`HOME`, `TMPDIR` with trailing `/`, `TEMP/TMP`,
`XDG_{CACHE,CONFIG,DATA,STATE}_HOME`, `PIP_CACHE_DIR`, `CARGO_HOME`,
`GOCACHE`, `GOMODCACHE`, `GOPATH`, `HF_HOME`, `npm_config_cache`,
`NPM_CONFIG_CACHE`); everything else is allow-listed (`PATH LANG LC_* TERM
USER LOGNAME SHELL`), which drops `DYLD_*`, `LD_*`, `SSH_AUTH_SOCK`, etc.
No `SBX_*` name is allow-listed, so the shim controls, probe inputs, arbitrary
future controls, and the legacy test overrides are all absent from the
confined child. This is an allow-list rebuild, not a two-variable unset.

## Enforcement probe

`sbx probe --request <path>` composes the profile, creates harmless synthetic
fixtures **outside** every policy-allowed path (scratch dir under
`SBX_PROBE_SCRATCH_BASE` or the system temp dir, with a canary file), spawns
itself as `sbx probe-child` (which applies the profile to its own process,
rebuilds the child environment exactly like `run`, then performs real
operations), and requires **all** of:

- an allowed write into the private temp **succeeds** (a dead/broken profile fails here);
- forbidden write outside allowed roots **fails with EPERM** (distinguished
  from unrelated errors via raw errno; ENOENT etc. fail the probe with detail);
- forbidden read of the canary **fails with EPERM**;
- a write into the **real inherited HOME** fails with EPERM;
- a loopback TCP connect **fails with EPERM** when the policy denies network
  (skipped when the policy allows);
- the canary file is intact afterwards (checked by the unsandboxed parent).

Any unexpected success ⇒ nonzero exit with diagnostics naming the check. The
probe never inspects generated profile text to decide enforcement.

Test seams (documented, feature-gated): with **and only with** Cargo feature
`test-overrides`, `SBX_FORCE_INIT_FAILURE=1` makes initialization fail without
touching the kernel; `SBX_ALLOW_ALL_PROFILE=1` makes the composer emit a
deliberately permissive profile so tests can prove the probe detects
non-enforcement. Ordinary `cargo build`, `cargo build --release`, and `cargo
test` do not honor either override: an inherited variable cannot make a
production helper permissive or force it to fail.

## Special risks

These integration and configuration risks can give a model access outside the
intended boundary without requiring a Seatbelt kernel escape:

- **MCP servers with permissions.** MCP servers are launched or contacted by
  OpenCode outside the managed shell's Seatbelt profile. Allowing an MCP server
  can therefore give the model the filesystem, network, credentials, and other
  host authority available to that server even when shell commands are
  confined. Keep MCP servers disabled by default, audit the tools they
  expose, and give them only narrowly scoped permissions and credentials.
- **Tool and policy misconfiguration.** The shell hook does not contain
  OpenCode's in-process file/web tools, other plugins, LSP processes, or
  TUI-only shell paths. Overbroad `allow` rules, incorrect resource patterns,
  or assumptions about configuration precedence can leave those paths open
  even when shell confinement works. Keep security invariants in trusted
  managed configuration, deny unnecessary extensions, and inspect OpenCode's
  effective configuration rather than checking only one source file.
- **Changes in OpenCode configuration logic.** An OpenCode update can change
  configuration merge order, permission matching, plugin hooks, tool actions,
  or process-launch paths. A previously safe configuration may then stop
  expressing the intended policy. Pin and review versions; after every upgrade,
  recheck the effective configuration and rerun the enforcement probe,
  native/managed integration tests, and adversarial tests for the new paths.
- **Local sockets and services when networking is allowed.** `network: "allow"`
  and network grants permit unrestricted networking, including loopback—not
  just Internet access. A confined command can connect to unsandboxed local
  services and ask them to read files, write files, or execute operations with
  their own host privileges. Unix-domain sockets can present the same confused-
  deputy risk where their paths are accessible. Do not expose privileged local
  control APIs to the sandbox, and keep networking denied unless it is needed.
- **Overbroad paths, grants, and writable security files.** `extra_read` can
  expose secrets, while `extra_write` and read-write grants can expose shared
  caches, startup files, or scripts that unsandboxed programs later execute.
  Per-spawn grants are emitted last and override earlier denies. Keep the
  helper, plugin, policy, and request state outside every model-writable root,
  and treat every writable path shared with the host as a potential
  code-execution channel.
- **Network-grant scope and lifetime.** Grants are shared by all sessions in
  the same project/worktree, and a TTL is only an admission window: a process
  admitted while networking was allowed retains that profile until it and its
  descendants exit. Revoking or expiring a grant does not cut off that process.
  See [Worktree-scoped network grants](network-grants.md).
- **Mach/XPC services.** The native baseline allows broad `mach-lookup`, even
  when networking is denied. Unsandboxed user or system services may therefore
  perform operations on behalf of a confined process. Filesystem and network
  rules do not remove this residual host attack surface; see
  [Security assumptions and known limitations](#security-assumptions-and-known-limitations).

## Security assumptions and known limitations

- **Undocumented Apple facilities.** `sandbox_apply`/`sandbox_compile_string`
  are private APIs (the classic `sandbox_init` no longer exists on macOS 26;
  see VERIFIED.md). Re-verify after every macOS upgrade; fail-closed behavior
  is the mitigation.
- **Deny-by-default for real HOME includes reads.** Ordinary tools that
  hardcode paths under the real home (rustup toolchains, ssh) need explicit
  `extra_read`/grants. The synthetic home keeps caches/pickles inside the
  sandbox.
- **`getcwd` metadata leak.** Ancestor *directories* of the workspace (up to
  `/`) are stat-able (`file-read-metadata` literals) because `getcwd(2)` walks
  them. No data, listings, or writes are granted.
- **mach-lookup is broad.** Sandboxed processes can still talk to unsandboxed
  user/system XPC services (classic Seatbelt residual risk; e.g. `open`).
  Locking mach per-service is a possible hardening follow-up.
- **DARWIN_USER_DIR (`/var/folders`) is denied.** Tools using confstr temp
  dirs instead of `TMPDIR` (e.g. xcode-select shims) print non-fatal cache
  errors; verified that `python3`/`git` still work.
- **Network control is binary** (deny/allow). Domain allowlists need the
  phase-2 TLS proxy.
- **Seatbelt checks both the provided and the resolved path.** This is good
  (symlink to a denied target is denied; `subpath "/var"` does not open
  `/private/var/db`), verified empirically; see VERIFIED.md.
- **Crash reports.** A profile that breaks process startup (not possible via
  this composer in normal operation, but possible via direct invalid-profile
  tests or future regressions) kills the child with SIGABRT and macOS writes a
  `.ips` crash report to `~/Library/Logs/DiagnosticReports` — harmless but visible.
- Paths are treated as UTF-8; the child environment drops non-UTF-8 parent
  variables.
