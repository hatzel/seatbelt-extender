# OpenCode V2 shell-containment spike

**Shell containment only.** This package adapts OpenCode V2 shell creation to the
native `sbx` helper. It does **not** guard in-process file tools (`read`, `edit`,
`glob`, `grep`), web tools, MCP/LSP processes, grants, TTL approvals, or TUI-only
shell paths. Do not describe an installation as full agent containment.

Implemented against the current V2 documentation (checked with OpenCode 2.3.0):

- <https://opencode.ai/docs/build/plugins>
- <https://opencode.ai/docs/build/plugins/server#shell>

It uses only `Plugin.define` and `ctx.shell.hook("create.before", ...)`; no V1 API
or command-string wrapping is used.

## Local load

Install dependencies in this directory (`npm ci --ignore-scripts`). Add the
**absolute** package path and trusted options to the desired project's
`opencode.json`/`opencode.jsonc`:

```jsonc
{
  "plugins": [
    {
      "package": "/absolute/path/to/seatbelt-extender/plugin",
      "options": {
        // Both paths are required, absolute, and lexically normalized.
        "binary": "/absolute/trusted/path/outside/the/project/sbx",
        "stateDir": "/absolute/private/state/outside/the/project",

        // Optional; defaults 10_000 and 3_600_000 respectively.
        "probeTimeoutMs": 10000,
        "requestTtlMs": 3600000
      }
    }
  ]
}
```

No global OpenCode configuration is read or changed. Unknown option fields,
relative/non-normalized paths, and invalid bounds fail closed. The native binary
and generated request directory must be outside both canonical project and
worktree writable roots. Consequently, placing `stateDir` under this repository's
`target/` is suitable for disposable fixture projects, but not for containing the
repository that owns that same `target/`.

OpenCode discovers these relationships. The plugin uses `ctx.location.directory`
and `ctx.location.project.canonical`, resolves symlinks, and canonicalizes every
event cwd. It does not invent a session ID: the V2 shell event has none.

## What each shell event does

1. The real exported `setup` registers the hook immediately. Later option,
   location, cwd, executable, request, and spawn errors reject `create.before`.
2. Project/worktree policy is built once: project/worktree writes and reads,
   fake-credential deny paths (`.env`, `.ssh`, `.aws`, `.gnupg`), empty grants,
   and `network: "deny"`. HOME and TMP are `.sandbox-home`/`.sandbox-tmp` in the
   worktree. An outside cwd is rejected rather than widening policy.
3. A unique per-command v1 request is written with `open("wx", 0o600)`, `fsync`,
   and atomic rename. Its `workdir` is the actual canonical event cwd. JSON never
   contains command text. Request state is hash-namespaced by project/worktree
   and policy; concurrent hooks never reuse a command request file.
4. Before the first command, the plugin asynchronously runs `sbx version`, checks
   the current JSON identity, and runs `sbx probe --request <that-request>`.
   Successful probes are cached only by static policy fingerprint + helper
   version; concurrent calls share one in-flight probe. Timeouts, spawn errors,
   nonzero probes, and malformed output reject the command. Failure is evicted,
   so later calls retry with fresh diagnostics. Separate plugin instances keep
   independent caches.
5. Only after successful validation/probe, the hook performs these edits:

   ```ts
   event.env.SBX_REQUEST = perCommandRequestPath
   event.env.SBX_REAL_SHELL = originalEventShell
   event.shell = absoluteCanonicalSbxBinary
   // event.command, event.cwd, event.timeout, and other env entries are untouched.
   ```

Cleanup is conservative: active hook files are skipped; stale cleanup scans at
most 128 entries and removes at most 16, ignores symlinks/unrelated files, and
retains each request for at least `requestTtlMs` and, when longer, the event
timeout plus one extra minute.

### Architectural containment limit

Once registered, the hook is fail closed: throwing must abort shell creation (the
V2.3.0 smoke returned an error when this was exercised). **If OpenCode never
loads/imports the plugin, or setup fails before registration, this hook cannot
block anything.** A reliable deployment needs independent plugin-load monitoring
or an outer launcher boundary; a voluntary plugin import is not an outer security
boundary. In-process file tools remain unguarded even when the hook loads.

## Native integration contract

The native `sbx` launcher implements the contract used by this plugin:

1. Keep `sbx run --request <path> -- <argv...>`, `sbx compose --request <path>`,
   `sbx probe --request <path>`, and `sbx version` working as explicit commands.
   `version` must retain the current JSON fields `name: "sbx"`, semver `version`,
   `os: "macos"`, and string `libsandbox_api`.
2. For shell replacement (typically argv `sbx -c <command>`, but all original
   shell arguments are legal), when both `SBX_REQUEST` and `SBX_REAL_SHELL` are
   present, validate both absolute paths and the request, apply the request
   profile, then exec exactly:

   ```text
   [SBX_REAL_SHELL, ...original argv after argv0]
   ```

   Do not insert `--`, reinterpret, concatenate, normalize, or otherwise rewrite
   the command/arguments. Invalid or missing controls, malformed/missing request,
   profile failure, and real-shell failure must exit nonzero with a diagnostic
   and never execute the real shell.
3. Remove **every `SBX_*` control variable** from the confined child environment,
   including the two shim inputs. Explicit subcommands must not accidentally
   enter shim mode through inherited controls; normal explicit native operation
   must remain available and fail closed on its own errors.
4. Successful `probe` (exit 0) must be the only enforcement-success signal. Probe
   diagnostics belong on stderr; no successful-enforcement fallback exists.

The plugin's tests fake this process interface; they do not emulate Seatbelt.

## Development checks

```sh
npm run typecheck
npm test                           # builds to ../target/plugin-build, runs node:test
npm run smoke:opencode             # isolated installed-V2 smoke with fake helper
cargo build --release --manifest-path ../Cargo.toml
npm run smoke:opencode:native      # installed V2 + real Seatbelt end to end
```

Generated JS, npm cache, disposable requests, logs, probe scratch files, and
fixture projects remain under the repository's `target/`. Tests exercise exact
command/argv forwarding, permissions, policy JSON, concurrent projects/probes,
failure/retry behavior, timeouts, path containment, options, and bounded cleanup.

Both OpenCode smokes start a private loopback OpenCode server with an allowlisted,
nonsensitive environment and isolated HOME/XDG directories. Each creates a session
and calls `/api/session/:id/shell` directly—no model/API provider—and uses a
marker-only invalid `.hg` fixture to stop project discovery inside the disposable
root.

- `smoke:opencode` verifies OpenCode 2.3.0's real `['-c', command]` spawn shape,
  exact command bytes, one probe, and control-variable removal with fake `sbx`.
- `smoke:opencode:native` uses `../target/release/sbx`, including the real kernel
  enforcement probe. It verifies exact command bytes and control-variable removal,
  then proves that a fake `.env` read, an outside-project write, and a descendant
  shell's outside-project write are all denied. Its disposable inherited HOME and
  probe scratch path also live under `target/`.

Other OpenCode callers may pass other shell flags; native integration tests cover
verbatim forwarding independently in the Rust suite. The fake-helper OpenCode
smoke tests plugin mechanics only; the native smoke is the joined kernel-backed
check. Neither smoke expands coverage to in-process tools or any of the other
unguarded surfaces listed at the top of this document.
