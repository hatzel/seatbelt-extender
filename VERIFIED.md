# Verified on this host — native helper and V2 shell integration

Host: **macOS 26.2 (build 25C56), arm64 (Mac16,1)**, SIP enabled.
Toolchain: rustc/cargo 1.93.0 (2026-01-19) at
`~/.rustup/toolchains/stable-aarch64-apple-darwin` (no PATH shims; run with
`PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$PATH"`).
Everything below was actually executed; nothing is assumed from documentation.

> Pending re-verification (2026-11-24): the managed example now hard-denies
> `external_directory`, and `scripts/vm-lab/` adds the adversarial VM harness.
> The local Bash checks and four analyzer + three mocked-driver tests pass, but
> the changed managed OpenCode smoke could not be rerun here because Node and
> OpenCode are unavailable on the current PATH. No Tart/VM provisioning has run.
> The results below describe the preceding configuration, not a completed VM
> red-team run.
>
> Worktree network grants were then added. `npm --prefix plugin run check`
> passed TypeScript checks and **36 plugin tests**, including TTL boundaries,
> persistence, revocation, concurrent issuance, corruption/write failure, native
> permission assertions, and allow/deny probe-cache partitioning.
> `npm --prefix plugin run smoke:opencode` also passed against a real isolated
> OpenCode 2.3.0 server with the new tools registered. The result was
> `target/opencode-v2-fake-hooked-smoke-1795558229320-5de0cac6-63f0-4646-a2b0-7051071b72bc/result.json`.
> No model provider was used, so native once/always UI behavior was not exercised.
> The real-kernel and native managed OpenCode suites were not rerun from this
> already-jailed shell; the native helper itself was unchanged by those grants.
>
> A later confined plugin check exposed that Homebrew Node also stats `/opt`
> during startup. A literal `/opt` metadata rule and a real kernel Node
> regression were added; rebuilding and rerunning the native suite remains
> pending in the confined authoring environment.

## Final test results (this host, this tree)

```
cargo build
  Finished dev profile successfully

cargo test
  unit tests (src, #[cfg(test)]):        25 passed, 0 failed
  kernel integration (tests/kernel.rs):  20 passed, 0 failed  (~2.3 s)

cargo test --features test-overrides
  unit tests:                            25 passed, 0 failed
  kernel integration:                    20 passed, 0 failed  (~1.6 s)

cargo build --release
  Finished release profile successfully

cargo test --release --test kernel production_binary_ignores_legacy_environment_overrides
  production release behavior/binary test: 1 passed, 0 failed

cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
  both passed
```

The native release executable used by these checks is
`target/release/sbx`; `target/release/sbx version` reports JSON with `name:
"sbx"`, version `0.1.0`, `os: "macos"`, and the modern libsandbox API string.
`test-overrides` exists only for the documented full test command. It enables
failure injection deliberately; a normal build has no ambient allow-all or
forced-failure behavior. A direct `strings ./target/release/sbx | grep -E
'SBX_(ALLOW_ALL_PROFILE|FORCE_INIT_FAILURE)'` scan also returned no matches.

## Joined OpenCode V2 verification (installed OpenCode 2.3.0)

The parent session additionally ran the plugin and all isolated OpenCode smokes:

```
npm --prefix plugin run check
  strict TypeScript typecheck passed
  25 plugin tests passed, 0 failed

npm --prefix plugin run smoke:opencode
  private V2 server + fake helper: passed
  observed original shell argv: ["-c", command]
  one probe; exact command bytes; no SBX_* controls in child

npm --prefix plugin run smoke:opencode:native
  private V2 server + target/release/sbx: passed
  real native enforcement probe and exact command bytes passed
  fake .env credential read denied
  direct outside-project write denied
  descendant shell outside-project write denied
  no SBX_* controls in child

npm --prefix plugin run smoke:opencode:managed
  mandatory configured sbx shell + realShell=/bin/sh: passed
  native real-Shell command forwarding and all native confinement checks passed
  unarmed sbx -c rejected; no canary executed
  untrusted .opencode/plugins setup canary did not execute
  global fixture allows project reads/edits and shell commands
  loaded config confirms sensitive/external reads ask; .env.example allowed
  global fixture denies plugins/MCP/skills by default with exact exceptions
```

All OpenCode smokes used private loopback servers, isolated HOME/XDG/request
state under `target/`, no model provider, no credentials, and no changes to the
host OpenCode configuration or background service. The native run's result was
`target/opencode-v2-native-smoke-1794698544926-617b7ef2-0cf4-40bd-b0f1-f5baa22cb1c9/result.json`.
The managed run's result was
`target/opencode-v2-native-mandatory-smoke-1795451355314-365f6dda-c70b-44fd-8658-4a0a4509063f/result.json`.
The managed fixture deliberately does not write system/MDM configuration or test
configuration precedence; it proves the native mandatory-launch mechanics and
global policy behavior. Production still requires actual system/managed config.
The native smoke also creates its disposable inherited HOME before probing: a
nonexistent HOME correctly makes the probe fail closed with ENOENT rather than
mistaking it for a Seatbelt denial.

## What the kernel tests proved

Each numbered item maps to the required coverage list:

1. **Command semantics** — `/bin/echo` with args containing spaces, `;`, `$(...)`,
   tabs, and quotes ran verbatim under the sandbox; child exit codes propagate
   (`sh -c 'exit 7'` → 7); cwd is the project root; stderr passes through;
   selected parent env vars pass, unlisted ones (`SBX_LEAKCANARY`,
   `DYLD_PRINT_LIBRARIES`) do not.
2. **Project read/write** — writes to new and nested-nonexistent paths under
   the project (`mkdir -p`, file creation) work; `ls` lists the project.
3. **Denied credential-like paths** — fake-secret fixtures at
   `project/.env`, `project/.ssh/id_ed25519`, a fake `home-real/.ssh/id_rsa`,
   `outside/vault/secret.txt`, and a deny nested *inside* the allowed project
   tree all return **EPERM**; adjacent allowed files read fine.
4. **Write containment** — writes outside allowed roots and to the request
   file itself (policy outside the child's writable paths) return EPERM;
   writes to the synthetic home and private temp succeed; `cd ..` above the
   workspace grants no data or write access.
5. **Inheritance** — children, grandchildren (`sh → sh → helper`), and a
   *detached background descendant whose parent shell exited* are all
   confined (outside write → EPERM, inside write → ok), with bounded waiting
   and cleanup.
6. **No escape via re-sandboxing** — a sandboxed child invoking the helper's
   `run` mode fails closed (never executes the requested command; the helper
   refuses or `sandbox_apply` rejects), as does `sandbox-exec -p
   '(allow default)'` — no output escapes.
7. **Env rebuild** — `HOME/TMPDIR/TEMP/XDG_*/PIP_CACHE_DIR/CARGO_HOME/
   GOMODCACHE/GOPATH/HF_HOME/npm_config_cache` are exactly the synthetic
   home/temp values (`TMPDIR` has the macOS trailing slash); the inherited
   real HOME is unwritable (EPERM; verified nothing was created).
8. **Grants** — a `read` grant on a fake secret allows exactly that read on
   the next spawn and its absence denies it again (same for `read-write`);
   grants need no profile mutation — only a different composition.
9. **Network** — loopback connect to a live listener is blocked under deny
   (EPERM) and succeeds under allow (listener observes the connection).
10. **Bypass attempts** — sibling prefix-confusable dir (`project-evil`)
    denied; symlink inside the project to a denied target denied (Seatbelt
    enforces on the resolved target); symlink to an allowed target allowed;
    filenames with `"`, `\`, `;`, `(`, `)`, newline, tab, and Unicode neither
    corrupt the profile nor bypass it; `..`-traversal through a shell cannot
    write above the workspace.
11. **Baseline utilities** — `sh/echo/cat/ls/mkdir/rm/date/head` all run;
    `python3` runs (capability-checked, present on this host).
12. **Fail-closed** — malformed JSON, unknown key, wrong version, relative or
    `..`-containing paths, bad `network`/grant `mode`/rule `match`,
    `home == project_root`, nonexistent project root, missing request file,
    missing `--`, and empty argv all exit nonzero with diagnostics and never
    execute the command. With the documented `test-overrides` test build,
    the `SBX_FORCE_INIT_FAILURE` seam exits 3 with the command unexecuted;
    ordinary debug/release binaries instead ignore that inherited variable.
13. **Probe** — passes on the enforcing profile with every required check
    reported (`held`); with `test-overrides`, **detects** the deliberately
    non-enforcing (`SBX_ALLOW_ALL_PROFILE=1`) profile and fails with actionable
    stderr diagnostics; passes with `network: allow` (network check skipped).
    The permissive-probe test uses a fake HOME under `target/`.
14. **Determinism** — composing the same request twice through the CLI
    yields byte-identical profiles; key order in the JSON does not matter;
    a different policy yields a different profile.
15. **Native shell shim, normal OpenCode form** — `sbx -c <command>` with both
    controls executes `/bin/sh` only after applying the request profile. Its
    stdout, stderr, cwd, and exit 23 matched a direct `/bin/sh` invocation byte
    for byte; literal command substitution, quotes, newlines, tabs, spaces,
    custom sh `$0`/positional parameters, and combined flags were unchanged.
    Script-file argv and a positional argument containing byte `0x80` also
    matched direct execution, proving no UTF-8 loss or added `--`/flags.
16. **Shim containment/environment** — a project write succeeded; reads of
    project and outside fake secrets and an outside write remained EPERM.
    `/usr/bin/env` contained no `SBX_*` entries despite shim, future, and probe
    controls in the parent. The actual OpenCode cwd was preserved rather than
    replaced with the default request root.
17. **Shim fail-closed dispatch and exec errors** — missing/partial/relative
    controls, nonexistent request/shell/project roots, a directory or malformed
    request, wrong schema, a nonexecutable shell, and zero-argument unknown
    invocation all failed nonzero with diagnostics and an untouched canary.
    An executable real-shell copy outside every exec-allowed root produced the
    shared exit-127 post-apply exec error, also without running the canary.
    The unit suite verifies real compile rejection; item 6 verifies actual
    nested apply rejection; the feature-only run/shim tests verify injected
    initialization failure with untouched canaries.
18. **Explicit priority and production cleanup** — inherited bogus shim controls
    did not alter `version`, `compose`, `run`, `child`, `probe`, or its internal
    `probe-child` dispatch. In a normal binary both legacy variables were
    ignored: a command ran despite forced-failure=1, outside write remained
    denied despite allow-all=1, and composed output stayed deny-default. The
    release executable contained neither legacy variable-name byte string.

## Semantic surprises discovered on this host (all verified empirically)

1. **`sandbox_init` is gone.** `/usr/lib/libsandbox.dylib` (install name
   `/usr/lib/libsandbox.1.dylib`) no longer exports `sandbox_init` /
   `sandbox_free_error` (the 26.2 SDK tbd lists only `_sandbox_*` symbols;
   the header has been deprecated since 10.8). The helper therefore uses the
   modern API that Apple's own `/usr/bin/sandbox-exec` imports — ABI
   confirmed by disassembling it:
   `sandbox_create_params`, `sandbox_set_param(params,key,value)`,
   `sandbox_compile_string(src,params,&errbuf) → handle (0 = failure)`,
   `sandbox_apply(handle) → 0 = success`,
   `sandbox_free_params`, `sandbox_free_profile`. There is **no** error
   freeing function; `sandbox-exec` leaks the error buffer, and so do we
   (we copy the string first).
2. **dyld aborts without the root directory.** With `deny default` and no
   `(allow file-read* (literal "/"))`, every process dies with SIGABRT inside
   `dyld4::CacheFinder` (verified via crash report: `ignition_halt` /
   `boot_boot`). Granting read on the root *directory vnode itself* fixes it;
   system subpaths (`/usr`, `/System`, ...) alone do not.
3. **Rule evaluation is last-match-wins.** Verified with ordered pairs:
   `allow(X)` then `deny(X)` → denied; `deny(X)` then `allow(X)` → allowed;
   a `literal` allow placed *before* a broader `subpath` deny loses to the
   deny. Specificity does **not** outrank order on this host. The composer
   exploits this: broad allows first, `deny_read` after them, grants last.
4. **Seatbelt checks both the provided and the resolved path.** A project
   symlink to a denied target is denied; `readlink /var/select/developer_dir`
   succeeds only when the *provided* `/var` prefix is allowed even though its
   resolved path `/private/var/select/...` was already allowed; conversely
   `cat /var/db/xcode_select_link` stays denied with `(subpath "/var")`
   allowed because the resolved `/private/var/db` is not. This makes the
   `/var` spelling grant safe.
5. **`getcwd(2)` walks every ancestor directory.** `pwd` fails with EPERM
   unless all ancestors of the cwd are stat-able; granting
   `file-read-metadata` on the *literal ancestor chain* of the workspace
   (plus project/home/temp roots) is sufficient — data and listings of those
   ancestors stay denied. Consequence: `cd` above the workspace can succeed
   (metadata only) but cannot read or write anything there.
6. **`/bin` and `/usr` are separate real directories** on this macOS
   (`/usr/bin/echo` does not exist; `echo` is at `/bin/echo`). Both are in the
   baseline. `/bin/sh` is a small selector binary that touches
   `/private/var/select/sh`; that path is in the read+exec baseline.
7. **xcode-select shims need the `/var` spelling and CLT exec.** `/usr/bin/python3`
   reads `/var/select/developer_dir` and execs
   `/Library/Developer/CommandLineTools/usr/bin/python3`. With both granted,
   python3/git work; they print **non-fatal** warnings because the shims'
   `xcrun_db-*` caches cannot be written to `/var/folders` (DARWIN_USER_DIR
   is denied by design; `TMPDIR` redirection does not affect confstr users).
8. **Network denial is EPERM at connect.** A loopback client under
   `(deny default)` fails with `Operation not permitted`; with
   `(allow network*)` it connects and the listener observes it.
9. **`file-map-executable` is not needed** for ordinary binaries/libraries on
   this host — `file-read*` covers dyld's mapping; the SIGABRT failure mode
   was purely the root-directory read.
10. **Nested `sandbox_apply` fails** (the child cannot re-sandbox itself),
    matching the historic `sandbox_init` contract; the helper also fails
    closed on its real-HOME guard before ever attempting apply in that case.

## Remaining limitations / integration caveats

- The joined checks prove the native release helper on the actual OpenCode V2
  session-shell creation path. The current plugin still covers shell creation
  only. In-process file/web tools, MCP/LSP, grants/TTL approvals, and TUI-only
  shell paths remain outside its containment boundary; see `plugin/README.md`.
- A real shell outside the system/worktree exec baseline is rejected by
  Seatbelt after profile application. Such a shell needs an explicit policy
  revision/grant design, not an unsandboxed fallback.
- Seatbelt and the modern compiler/apply ABI remain private, host-version-
  specific facilities. Repeat the probe and integration suite after macOS
  upgrades. `test-overrides` is a development-only feature and must not be
  enabled for a deployed helper.
