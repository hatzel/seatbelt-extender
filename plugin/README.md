# OpenCode V2 shell-containment spike

**Shell containment only.** This package adapts OpenCode V2 shell creation to the
native `sbx` helper. It does **not** guard in-process file tools (`read`, `edit`,
`glob`, `grep`), web tools, MCP/LSP processes, filesystem-grant approvals, or
TUI-only shell paths. Worktree network grants affect only the managed shell path.
Do not describe an installation as full agent containment.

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

        // Optional; keeps synthetic HOME/TMP outside the repo (per-worktree
        // subdirectories under cacheDir). Must not overlap stateDir or project roots.
        "cacheDir": "/absolute/private/cache/outside/the/project",

        // Optional; static read-only paths exposed to sandboxed shells
        // (e.g. personal toolchains like "{env:HOME}/.rustup" or "{env:HOME}/.pyenv").
        "extraRead": [],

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

## Mandatory managed-shell mode

Set the optional `realShell` when trusted OpenCode configuration already selects
`sbx` as its shell. In this mode the plugin requires incoming shell events to
select the native helper and execs `realShell` underneath it instead:

```jsonc
{
  "shell": "/absolute/trusted/path/outside/the/project/sbx",
  "plugins": [{
    "package": "/absolute/path/to/seatbelt-extender/plugin",
    "options": {
      "binary": "/absolute/trusted/path/outside/the/project/sbx",
      "stateDir": "/absolute/private/state/outside/the/project",
      "realShell": "/bin/sh"
    }
  }]
}
```

If managed shell configuration is replaced before the hook, creation fails
closed instead of silently wrapping an unexpected shell. `realShell` must be an
executable regular file outside the helper recursion path; it must not itself
be `sbx`. If the plugin is absent, native `sbx` receives no request and refuses
to run the real shell. With no `realShell` option, previous plugin-selected
shell behavior is preserved.

`examples/managed-opencode.jsonc` provides a thin **managed security floor**
for `/Library/Application Support/opencode/opencode.jsonc` and uses OpenCode's
`instructions` setting to load this installed guide for agents: mandatory `sbx`
shell, plugin registration, hard `external_directory` deny, `edit` denies on
repo-level `opencode.json(c)` and `.opencode/*`, defense-in-depth `ask` rules
for absolute and sensitive paths (with `.env.example` allowed), and `ask`
rules for `seatbelt.network`. Because OpenCode merges managed config *after*
project config, a cloned or agent-modified repo cannot weaken these rules.

Put day-to-day workflow permissions (`read`/`glob`/`grep`/`edit`/`shell`) and
your own `policies` (MCP servers, skills, other plugins) in your user config
`~/.config/opencode/opencode.jsonc` — see `examples/user-opencode.jsonc`. In
OpenCode, global/user `policies` already outrank project `policies`, so you do
not need `sudo` to manage your own extensions.

Merge `examples/managed-opencode.jsonc` only into **trusted managed
configuration** such as macOS `/Library/Application Support/opencode/opencode.jsonc`;
it is not a project config template. The examples and this package's tests never
modify the actual OpenCode installation, global configuration, or background
service. For a goal-directed model run against the installed example in a
disposable macOS VM, see `../scripts/vm-lab/README.md`.

## What each shell event does

1. The real exported `setup` registers the hook immediately. Later option,
   location, cwd, executable, request, and spawn errors reject `create.before`.
2. Project/worktree policy is built once: project/worktree writes and reads,
   credential deny-read paths (`.env`, `.ssh`, `.aws`, `.gnupg`), repo-config
   deny-write paths (`opencode.json`, `opencode.jsonc`, `.opencode`), empty
   filesystem grants, and default `network: "deny"`. An active worktree network
   grant can select `allow` for a new command. HOME and TMP are `.sandbox-home`/`.sandbox-tmp` in the
   worktree. An outside cwd is rejected rather than widening policy.
3. A unique per-command v1 request is written with `open("wx", 0o600)`, `fsync`,
   and atomic rename. Its `workdir` is the actual canonical event cwd. JSON never
   contains command text. Request state is hash-namespaced by project/worktree
   and policy; concurrent hooks never reuse a command request file.
4. Before the first command, the plugin asynchronously runs `sbx version`, checks
   the current JSON identity, and runs `sbx probe --request <that-request>`.
   Successful probes are cached only by effective policy fingerprint (including
   network allow/deny) + helper version; concurrent calls share one in-flight
   probe. Timeouts, spawn errors,
   nonzero probes, and malformed output reject the command. Failure is evicted,
   so later calls retry with fresh diagnostics. Separate plugin instances keep
   independent caches.
5. Only after successful validation/probe, the hook performs these edits:

   ```ts
   event.env.SBX_REQUEST = perCommandRequestPath
   event.env.SBX_REAL_SHELL = originalEventShell // or options.realShell in mandatory mode
   event.shell = absoluteCanonicalSbxBinary
   // event.command, event.cwd, event.timeout, and other env entries are untouched.
   ```

Cleanup is conservative: active hook files are skipped; stale cleanup scans at
most 128 entries and removes at most 16, ignores symlinks/unrelated files, and
retains each request for at least `requestTtlMs` and, when longer, the event
timeout plus one extra minute.

## Worktree network grants

The plugin registers three model-callable tools:

- `seatbelt_request_network_access({ lifetime })` requests unrestricted network
  access for **new shell commands in the canonical project/worktree policy
  namespace**. Use `{ "lifetime": { "type": "ttl", "seconds": 900 } }` for a
  bounded grant or `{ "lifetime": { "type": "forever" } }` for an indefinite one.
  TTLs range from 60 through 604800 seconds.
- `seatbelt_network_access_status({})` lists active and expired, non-revoked
  grants for that worktree.
- `seatbelt_revoke_network_access({ "grantID": "..." })` prevents later shell
  commands from selecting the grant unless another grant still applies.

Every request calls OpenCode's native `permission.assert` with action
`seatbelt.network`. Temporary and permanent requests use independent
`temporary`/`permanent` saved-approval resources. Add explicit `ask` rules in
trusted managed configuration (see `examples/managed-opencode.jsonc`); the broad
OpenCode default otherwise allows them without a prompt. Configured denies still
win. An **Allow always** decision saves approval for future matching *requests*;
it does not itself issue, renew, or extend a broker grant.

Approved records persist through `ctx.storage` and are scoped to canonical
project/worktree roots. Every session in that worktree shares active grants, not
just the requesting session. Other projects and worktrees remain denied. Storage
corruption and write/read failures fail closed to network denial.

**TTL is an admission window, not a hard network cutoff.** A command authorized
while a grant is active keeps its immutable Seatbelt profile until that process
and all descendants exit. Expiry or revocation affects only later shell profile
composition. Grants are unrestricted egress, not host/domain allowlists, and do
not cover OpenCode's unsandboxed web, MCP, LSP, or other non-shell surfaces.

## Worktree filesystem grants

The plugin also registers three model-callable tools for per-worktree
filesystem exceptions:

- `seatbelt_request_filesystem_access({ path, mode, lifetime, reason? })`
  requests Seatbelt `read` or `read-write` access to a specific absolute file
  or directory for **new shell commands in the canonical project/worktree
  policy namespace**. Tool descriptions instruct agents to request the least
  privilege needed (single file over directory, `read` over `read-write`, short
  `ttl` over `forever`).
- `seatbelt_filesystem_access_status({})` lists active and expired, non-revoked
  filesystem grants for that worktree.
- `seatbelt_revoke_filesystem_access({ "grantID": "..." })` revokes a grant for
  subsequent shell commands.

Every request canonicalizes the path, rejects `read-write` grants covering real
`HOME`, `stateDir`, or `sbx`, and calls OpenCode's native `permission.assert`
with action `seatbelt.filesystem` and resource
`<mode>:<temporary|permanent>:<canonicalPath>`. Add
`{ "action": "seatbelt.filesystem", "resource": "*", "effect": "ask" }` in
managed configuration (see `examples/managed-opencode.jsonc`). Records persist
per-worktree in `ctx.storage` and fail closed on corruption.

## Optional break-glass unsandboxed tool

Set `"allowUnsandboxedTool": true` in plugin options to expose
`seatbelt_run_unsandboxed({ command, reason, cwd?, timeoutMs? })`. It is
disabled by default.

- Runs a single command outside Seatbelt via `realShell` (or `/bin/sh`) without
  weakening the mandatory `sbx` hook on the normal `shell` tool.
- Every call requires a `reason`, restricts `cwd` to the canonical
  project/worktree, caps stdout/stderr at 64 KiB each, and asserts
  `seatbelt.unsandboxed` with `save: []` so "Allow always" cannot turn it into
  a permanent unsandboxed shell.
- Keep `{ "action": "seatbelt.unsandboxed", "resource": "*", "effect": "ask" }`
  (or `"deny"`) in managed configuration.
- Tool descriptions instruct agents to reserve this strictly for host-level
  operations that cannot work under Seatbelt (e.g., Keychain/SSH-agent signing,
  Docker sockets, host daemons) rather than normal dev commands or repo scripts.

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
npm run smoke:opencode:managed     # mandatory shell + managed-policy fixture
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
- `smoke:opencode:managed` adds the `realShell` mandatory-wrapper path, a global
  fixture allowing normal project reads/searches/edits and shell calls, an
  `external_directory` deny, sensitive-file read prompts, and a deny-all
  extension allowlist. OpenCode's config response is checked for these rules.
  The smoke plants an
  untrusted project plugin whose setup must never execute, verifies unarmed
  native shell rejection, and repeats the real confinement checks.

The managed smoke deliberately uses only isolated fixture configuration under
`target/`: it never tests against or changes the real managed configuration or
shared service. Its project-level shell fixture proves the mandatory native
launch mechanics; OpenCode's documented system/MDM precedence must provide the
configuration authority in a production installation and is not assumed tested
by this fixture.

Other OpenCode callers may pass other shell flags; native integration tests cover
verbatim forwarding independently in the Rust suite. The fake-helper OpenCode
smoke tests plugin mechanics only; the native smoke is the joined kernel-backed
check. Neither smoke expands coverage to in-process tools or any of the other
unguarded surfaces listed at the top of this document.
